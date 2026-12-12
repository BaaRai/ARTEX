package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"golang.org/x/net/proxy"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/rclonecrypt"
)

const (
	s3ConfigSettingKey = "s3_storage_config"
	s3SecretMask       = "__masked__"
	s3ReadMaxBytes     = 2 << 20 // 2 MiB (matches /api/workspace/read)
	s3UploadMaxBytes          = 100 << 20
	s3ListMaxEntries          = 5_000
	s3RecursiveListMaxEntries = 50_000
)

type s3StorageConfig struct {
	Enabled                      bool   `json:"enabled"`
	Endpoint                     string `json:"endpoint"`
	Region                       string `json:"region"`
	Bucket                       string `json:"bucket"`
	Prefix                       string `json:"prefix"`
	AccessKeyID                  string `json:"access_key_id"`
	SecretAccessKey              string `json:"secret_access_key"`
	ForcePathStyle               bool   `json:"force_path_style"`
	InsecureSkipVerify           bool   `json:"insecure_skip_verify"`
	CryptEnabled                 bool   `json:"crypt_enabled"`
	CryptPassword                string `json:"crypt_password"`
	CryptSalt                    string `json:"crypt_salt"`
	CryptPasswordsObscured       bool   `json:"crypt_passwords_obscured"`
	CryptFilenameEncryption      string `json:"crypt_filename_encryption"`
	CryptDirectoryNameEncryption bool   `json:"crypt_directory_name_encryption"`
	CryptFilenameEncoding        string `json:"crypt_filename_encoding"`
	TorProxy                     string `json:"tor_proxy"`
	TorForUploads                bool   `json:"tor_for_uploads"`
	TorForDownloads              bool   `json:"tor_for_downloads"`
}

const defaultS3TorProxy = "socks5h://127.0.0.1:9050"

func defaultS3StorageConfig() s3StorageConfig {
	return s3StorageConfig{
		Region:                       "us-east-1",
		CryptFilenameEncryption:      rclonecrypt.FilenameModeStd,
		CryptDirectoryNameEncryption: true,
		CryptFilenameEncoding:        rclonecrypt.EncodingBase32,
		TorProxy:                     defaultS3TorProxy,
	}
}

func (c s3StorageConfig) masked() s3StorageConfig {
	out := c
	if out.SecretAccessKey != "" {
		out.SecretAccessKey = s3SecretMask
	}
	if out.CryptPassword != "" {
		out.CryptPassword = s3SecretMask
	}
	if out.CryptSalt != "" {
		out.CryptSalt = s3SecretMask
	}
	return out
}

func (c s3StorageConfig) mergeMasked(prev s3StorageConfig) s3StorageConfig {
	if c.SecretAccessKey == s3SecretMask {
		c.SecretAccessKey = prev.SecretAccessKey
	}
	if c.CryptPassword == s3SecretMask {
		c.CryptPassword = prev.CryptPassword
	}
	if c.CryptSalt == s3SecretMask {
		c.CryptSalt = prev.CryptSalt
	}
	return c
}

func (c *s3StorageConfig) normalizeAndValidate() error {
	c.Endpoint = strings.TrimSpace(c.Endpoint)
	c.Region = strings.TrimSpace(c.Region)
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	c.Bucket = strings.TrimSpace(c.Bucket)
	c.Prefix = strings.Trim(strings.TrimSpace(c.Prefix), "/")
	c.AccessKeyID = strings.TrimSpace(c.AccessKeyID)
	if c.CryptFilenameEncryption == "" {
		c.CryptFilenameEncryption = rclonecrypt.FilenameModeStd
	}
	if c.CryptFilenameEncoding == "" {
		c.CryptFilenameEncoding = rclonecrypt.EncodingBase32
	}
	c.TorProxy = strings.TrimSpace(c.TorProxy)
	if (c.TorForUploads || c.TorForDownloads) && c.TorProxy == "" {
		c.TorProxy = defaultS3TorProxy
	}

	if !c.Enabled {
		return nil
	}
	if c.TorForUploads || c.TorForDownloads {
		if _, _, err := parseS3TorProxy(c.TorProxy); err != nil {
			return err
		}
	}
	if c.Bucket == "" || strings.ContainsAny(c.Bucket, "/\\:@?# ") {
		return errors.New("a valid S3 bucket name is required")
	}
	if c.Prefix != "" && (path.Clean(c.Prefix) != c.Prefix || strings.Contains(c.Prefix, "..") || strings.ContainsAny(c.Prefix, "\\?#")) {
		return errors.New("invalid S3 prefix")
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("S3 endpoint must be a valid http(s) URL without credentials or query")
		}
	}
	if (c.AccessKeyID != "") != (c.SecretAccessKey != "") {
		return errors.New("both access key ID and secret access key must be set")
	}
	if c.CryptEnabled {
		if _, err := rclonecrypt.NewCipher(rclonecrypt.Config{
			Password:                c.CryptPassword,
			Salt:                    c.CryptSalt,
			PasswordsObscured:       c.CryptPasswordsObscured,
			FilenameEncryption:      c.CryptFilenameEncryption,
			DirectoryNameEncryption: c.CryptDirectoryNameEncryption,
			FilenameEncoding:        c.CryptFilenameEncoding,
		}); err != nil {
			return err
		}
	}
	return nil
}

type s3Runtime struct {
	cfg          s3StorageConfig
	client       *s3.Client // used for reads/lists/downloads (routes via Tor when TorForDownloads is true)
	uploadClient *s3.Client // used for uploads/deletes (routes via Tor when TorForUploads is true)
	uploader     *manager.Uploader
	cipher       *rclonecrypt.Cipher
}

func parseS3TorProxy(raw string) (hostPort string, auth *proxy.Auth, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = defaultS3TorProxy
	}
	if !strings.Contains(s, "://") {
		s = "socks5h://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Host == "" {
		return "", nil, errors.New("Tor proxy must be a valid socks5:// or socks5h:// host:port address")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return "", nil, errors.New("Tor proxy must include a port (e.g. socks5h://127.0.0.1:9050)")
	}
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: pw}
	}
	return u.Host, auth, nil
}

func buildS3Client(ctx context.Context, cfg s3StorageConfig, useTor bool) (*s3.Client, error) {
	var torDialer proxy.Dialer
	if useTor {
		hostPort, auth, err := parseS3TorProxy(cfg.TorProxy)
		if err != nil {
			return nil, err
		}
		// golang.org/x/net/proxy SOCKS5 resolves hostnames remotely over Tor (ATYP=0x03), preventing DNS leaks.
		d, err := proxy.SOCKS5("tcp", hostPort, auth, &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second})
		if err != nil {
			return nil, fmt.Errorf("configure Tor SOCKS5 proxy: %w", err)
		}
		torDialer = d
	}

	httpClient := awshttp.NewBuildableClient().WithTransportOptions(func(t *http.Transport) {
		t.ResponseHeaderTimeout = 5 * time.Minute
		t.MaxIdleConns = 32
		t.MaxIdleConnsPerHost = 16
		t.IdleConnTimeout = 90 * time.Second
		if cfg.InsecureSkipVerify {
			if t.TLSClientConfig == nil {
				t.TLSClientConfig = &tls.Config{}
			}
			t.TLSClientConfig.InsecureSkipVerify = true
		}
		if torDialer != nil {
			t.Proxy = nil
			if cd, ok := torDialer.(proxy.ContextDialer); ok {
				t.DialContext = cd.DialContext
			} else {
				t.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
					return torDialer.Dial(network, addr)
				}
			}
		}
	})
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(cfg.Region),
		awsconfig.WithHTTPClient(httpClient),
	}
	if cfg.AccessKeyID != "" && cfg.SecretAccessKey != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("load S3 config: %w", err)
	}
	return s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
		o.UsePathStyle = cfg.ForcePathStyle
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	}), nil
}

type s3StorageCache struct {
	mu      sync.Mutex
	runtime *s3Runtime
}

func (c *s3StorageCache) invalidate() {
	c.mu.Lock()
	c.runtime = nil
	c.mu.Unlock()
}

func buildS3Runtime(ctx context.Context, cfg s3StorageConfig) (*s3Runtime, error) {
	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, errors.New("S3 storage is not enabled")
	}

	var cipher *rclonecrypt.Cipher
	if cfg.CryptEnabled {
		var err error
		cipher, err = rclonecrypt.NewCipher(rclonecrypt.Config{
			Password:                cfg.CryptPassword,
			Salt:                    cfg.CryptSalt,
			PasswordsObscured:       cfg.CryptPasswordsObscured,
			FilenameEncryption:      cfg.CryptFilenameEncryption,
			DirectoryNameEncryption: cfg.CryptDirectoryNameEncryption,
			FilenameEncoding:        cfg.CryptFilenameEncoding,
		})
		if err != nil {
			return nil, err
		}
	}

	readClient, err := buildS3Client(ctx, cfg, cfg.TorForDownloads)
	if err != nil {
		return nil, err
	}
	uploadClient := readClient
	if cfg.TorForUploads != cfg.TorForDownloads {
		uploadClient, err = buildS3Client(ctx, cfg, cfg.TorForUploads)
		if err != nil {
			return nil, err
		}
	}
	uploader := manager.NewUploader(uploadClient, func(u *manager.Uploader) {
		u.PartSize = 5 * 1024 * 1024 // 5 MiB parts for reliable streaming over WAN/VPN tunnels
		u.Concurrency = 2
	})
	return &s3Runtime{cfg: cfg, client: readClient, uploadClient: uploadClient, uploader: uploader, cipher: cipher}, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// List implements agent.S3Client.
func (rt *s3Runtime) List(ctx context.Context, relPath string) ([]agent.S3Entry, error) {
	rel, err := sanitizeS3RelPath(relPath)
	if err != nil {
		return nil, err
	}
	prefix, err := rt.buildKey(rel, true)
	if err != nil {
		return nil, err
	}
	entries := make([]agent.S3Entry, 0, 64)
	seen := make(map[string]bool)
	var token *string
	for len(entries) < s3ListMaxEntries {
		out, err := rt.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(rt.cfg.Bucket),
			Prefix:            aws.String(prefix),
			Delimiter:         aws.String("/"),
			MaxKeys:           aws.Int32(1000),
			ContinuationToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("S3 list failed: %w", err)
		}
		for _, cp := range out.CommonPrefixes {
			rawName := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), prefix), "/")
			if rawName == "" {
				continue
			}
			name := rawName
			if rt.cipher != nil {
				if dec, decErr := rt.cipher.DecryptDirSegment(rawName); decErr == nil && dec != "" {
					name = dec
				}
			}
			entryPath := name
			if rel != "" {
				entryPath = rel + "/" + name
			}
			if seen["d:"+entryPath] {
				continue
			}
			seen["d:"+entryPath] = true
			entries = append(entries, agent.S3Entry{Name: name, Path: entryPath, Dir: true})
		}
		for _, obj := range out.Contents {
			rawName := strings.TrimPrefix(aws.ToString(obj.Key), prefix)
			if rawName == "" || strings.HasSuffix(rawName, "/") {
				continue
			}
			name := rawName
			size := aws.ToInt64(obj.Size)
			if rt.cipher != nil {
				if dec, decErr := rt.cipher.DecryptFileSegment(rawName); decErr == nil && dec != "" {
					name = dec
				}
				if plainSize, szErr := rclonecrypt.DecryptedSize(size); szErr == nil {
					size = plainSize
				}
			}
			entryPath := name
			if rel != "" {
				entryPath = rel + "/" + name
			}
			if seen["f:"+entryPath] {
				continue
			}
			seen["f:"+entryPath] = true
			var mtime int64
			if obj.LastModified != nil {
				mtime = obj.LastModified.UnixMilli()
			}
			entries = append(entries, agent.S3Entry{Name: name, Path: entryPath, Dir: false, Size: size, MTime: mtime})
		}
		if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
			break
		}
		token = out.NextContinuationToken
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries, nil
}

// Read implements agent.S3Client (on-demand decrypted read up to 2 MiB).
func (rt *s3Runtime) Read(ctx context.Context, relPath string) (agent.S3ReadResult, error) {
	rel, err := sanitizeS3RelPath(relPath)
	if err != nil || rel == "" {
		return agent.S3ReadResult{}, errors.New("valid file path is required")
	}
	key, err := rt.buildKey(rel, false)
	if err != nil {
		return agent.S3ReadResult{}, err
	}
	head, err := rt.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return agent.S3ReadResult{}, fmt.Errorf("object not found: %w", err)
	}
	encSize := aws.ToInt64(head.ContentLength)
	plainSize := encSize
	if rt.cipher != nil {
		if ps, szErr := rclonecrypt.DecryptedSize(encSize); szErr == nil {
			plainSize = ps
		}
	}
	if plainSize > s3ReadMaxBytes {
		return agent.S3ReadResult{Path: rel, Size: plainSize, TooLarge: true}, nil
	}
	obj, err := rt.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return agent.S3ReadResult{}, fmt.Errorf("S3 read failed: %w", err)
	}
	defer obj.Body.Close()
	var reader io.Reader = obj.Body
	if rt.cipher != nil {
		dec, decErr := rt.cipher.DecryptReader(obj.Body)
		if decErr != nil {
			return agent.S3ReadResult{}, fmt.Errorf("rclone decrypt failed: %w", decErr)
		}
		reader = dec
	}
	data, err := io.ReadAll(io.LimitReader(reader, s3ReadMaxBytes+1))
	if err != nil {
		return agent.S3ReadResult{}, err
	}
	if int64(len(data)) > s3ReadMaxBytes {
		return agent.S3ReadResult{Path: rel, Size: plainSize, TooLarge: true}, nil
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return agent.S3ReadResult{Path: rel, Size: int64(len(data)), Binary: true}, nil
	}
	return agent.S3ReadResult{Path: rel, Size: int64(len(data)), Content: string(data)}, nil
}

// UploadStream implements agent.S3Client using streaming S3 Multipart Upload
// and on-the-fly rclone crypt encryption (O(10 MiB) RAM, zero local disk).
func (rt *s3Runtime) UploadStream(ctx context.Context, relPath string, r io.Reader) (int64, error) {
	rel, err := sanitizeS3RelPath(relPath)
	if err != nil || rel == "" {
		return 0, errors.New("valid destination path is required")
	}
	key, err := rt.buildKey(rel, false)
	if err != nil {
		return 0, err
	}
	counter := &countingReader{r: r}
	var body io.Reader = counter
	if rt.cipher != nil {
		encReader, err := rt.cipher.EncryptReader(counter)
		if err != nil {
			return 0, err
		}
		body = encReader
	}
	if _, err := rt.uploader.Upload(ctx, &s3.PutObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
		Body:   body,
	}); err != nil {
		return counter.n, fmt.Errorf("S3 upload failed: %w", err)
	}
	return counter.n, nil
}

// DownloadTo implements agent.S3Client, streaming decrypted bytes into w.
func (rt *s3Runtime) DownloadTo(ctx context.Context, relPath string, w io.Writer) (int64, error) {
	rel, err := sanitizeS3RelPath(relPath)
	if err != nil || rel == "" {
		return 0, errors.New("valid source path is required")
	}
	key, err := rt.buildKey(rel, false)
	if err != nil {
		return 0, err
	}
	obj, err := rt.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return 0, fmt.Errorf("S3 download failed: %w", err)
	}
	defer obj.Body.Close()
	var reader io.Reader = obj.Body
	if rt.cipher != nil {
		dec, err := rt.cipher.DecryptReader(obj.Body)
		if err != nil {
			return 0, fmt.Errorf("rclone decrypt failed: %w", err)
		}
		reader = dec
	}
	return io.Copy(w, reader)
}

// Delete implements agent.S3Client.
func (rt *s3Runtime) Delete(ctx context.Context, relPath string, isDir bool) error {
	rel, err := sanitizeS3RelPath(relPath)
	if err != nil || rel == "" {
		return errors.New("valid path is required")
	}
	if !isDir {
		key, err := rt.buildKey(rel, false)
		if err != nil {
			return err
		}
		_, err = rt.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(rt.cfg.Bucket),
			Key:    aws.String(key),
		})
		return err
	}
	prefix, err := rt.buildKey(rel, true)
	if err != nil {
		return err
	}
	var token *string
	for {
		out, err := rt.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(rt.cfg.Bucket),
			Prefix:            aws.String(prefix),
			MaxKeys:           aws.Int32(1000),
			ContinuationToken: token,
		})
		if err != nil {
			return fmt.Errorf("S3 list for delete failed: %w", err)
		}
		if len(out.Contents) > 0 {
			objs := make([]types.ObjectIdentifier, 0, len(out.Contents))
			for _, o := range out.Contents {
				objs = append(objs, types.ObjectIdentifier{Key: o.Key})
			}
			if _, err := rt.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: aws.String(rt.cfg.Bucket),
				Delete: &types.Delete{Objects: objs, Quiet: aws.Bool(true)},
			}); err != nil {
				return fmt.Errorf("S3 batch delete failed: %w", err)
			}
		}
		if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
			break
		}
		token = out.NextContinuationToken
	}
	return nil
}

// initS3Helper wires agent built-in S3 tools and starts a loopback-only
// ephemeral HTTP helper (127.0.0.1:0) for the `artex-s3` Bash CLI so workers
// can stream target data directly to S3 + rclone crypt without S3 credentials.
func (s *Server) initS3Helper() {
	agent.SetGlobalS3Client(func(ctx context.Context) (agent.S3Client, error) {
		return s.getS3Runtime(ctx)
	})

	var tokBytes [32]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return
	}
	token := hex.EncodeToString(tokBytes[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/info":
			s.s3HelperInfo(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/head":
			s.s3Head(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/list":
			s.s3List(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/read":
			s.s3Read(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/download":
			s.s3Download(w, r)
		case (r.Method == http.MethodPut || r.Method == http.MethodPost) && r.URL.Path == "/stream":
			s.s3StreamUpload(w, r)
		case r.Method == http.MethodDelete && r.URL.Path == "/delete":
			s.s3Delete(w, r)
		default:
			writeErr(w, http.StatusNotFound, "not found")
		}
	})

	srv := &http.Server{Handler: handler}
	agent.SetGlobalS3Helper("http://"+ln.Addr().String(), token)
	go func() {
		_ = srv.Serve(ln)
	}()
	if s.ctx != nil {
		go func() {
			<-s.ctx.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()
	}
}

func (s *Server) loadS3Config() (s3StorageConfig, bool, error) {
	cfg := defaultS3StorageConfig()
	if s.m == nil || s.m.PG() == nil {
		return cfg, false, nil
	}
	raw, ok, err := s.m.PG().GetSetting(s3ConfigSettingKey)
	if err != nil {
		return cfg, false, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return cfg, false, nil
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return defaultS3StorageConfig(), false, err
	}
	return cfg, true, nil
}

func (s *Server) getS3Runtime(ctx context.Context) (*s3Runtime, error) {
	s.s3Cache.mu.Lock()
	if s.s3Cache.runtime != nil {
		rt := s.s3Cache.runtime
		s.s3Cache.mu.Unlock()
		return rt, nil
	}
	s.s3Cache.mu.Unlock()

	cfg, ok, err := s.loadS3Config()
	if err != nil {
		return nil, err
	}
	if !ok || !cfg.Enabled {
		return nil, errors.New("S3 storage is not configured")
	}
	rt, err := buildS3Runtime(ctx, cfg)
	if err != nil {
		return nil, err
	}
	s.s3Cache.mu.Lock()
	s.s3Cache.runtime = rt
	s.s3Cache.mu.Unlock()
	return rt, nil
}

func sanitizeS3RelPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "." || p == "/" {
		return "", nil
	}
	if strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return "", errors.New("invalid path")
	}
	p = strings.Trim(p, "/")
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("invalid path segment")
		}
	}
	return p, nil
}

func (rt *s3Runtime) buildKey(rel string, isDir bool) (string, error) {
	var enc string
	if rt.cipher != nil {
		var err error
		if isDir {
			enc, err = rt.cipher.EncryptDirPath(rel)
		} else {
			enc, err = rt.cipher.EncryptFilePath(rel)
		}
		if err != nil {
			return "", err
		}
	} else {
		enc = rel
	}
	key := enc
	if rt.cfg.Prefix != "" {
		if key != "" {
			key = rt.cfg.Prefix + "/" + key
		} else {
			key = rt.cfg.Prefix
		}
	}
	if isDir && key != "" && !strings.HasSuffix(key, "/") {
		key += "/"
	}
	return key, nil
}

// GET /api/s3/config
func (s *Server) s3GetConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, configured, err := s.loadS3Config()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": configured && cfg.Enabled && cfg.Bucket != "",
		"config":     cfg.masked(),
	})
}

// PUT /api/s3/config
func (s *Server) s3PutConfig(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.PG() == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var incoming s3StorageConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&incoming); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	prev, _, _ := s.loadS3Config()
	cfg := incoming.mergeMasked(prev)
	if err := cfg.normalizeAndValidate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.m.PG().SetSetting(s3ConfigSettingKey, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.s3Cache.invalidate()
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": cfg.Enabled && cfg.Bucket != "",
		"config":     cfg.masked(),
	})
}

// POST /api/s3/test
func (s *Server) s3TestConfig(w http.ResponseWriter, r *http.Request) {
	var incoming s3StorageConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&incoming); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	prev, _, _ := s.loadS3Config()
	cfg := incoming.mergeMasked(prev)
	cfg.Enabled = true
	rt, err := buildS3Runtime(r.Context(), cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	prefix, err := rt.buildKey("", true)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	out, err := rt.client.ListObjectsV2(r.Context(), &s3.ListObjectsV2Input{
		Bucket:    aws.String(rt.cfg.Bucket),
		Prefix:    aws.String(prefix),
		Delimiter: aws.String("/"),
		MaxKeys:   aws.Int32(5),
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// If upload Tor routing differs from download routing, verify the upload path too.
	if rt.uploadClient != rt.client {
		if _, err := rt.uploadClient.ListObjectsV2(r.Context(), &s3.ListObjectsV2Input{
			Bucket:    aws.String(rt.cfg.Bucket),
			Prefix:    aws.String(prefix),
			Delimiter: aws.String("/"),
			MaxKeys:   aws.Int32(1),
		}); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "Tor upload path failed: " + err.Error()})
			return
		}
	}

	samples := make([]string, 0, 5)
	decryptedCount := 0
	for _, cp := range out.CommonPrefixes {
		seg := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), prefix), "/")
		if seg == "" {
			continue
		}
		if rt.cipher != nil {
			if dec, decErr := rt.cipher.DecryptDirSegment(seg); decErr == nil {
				seg = dec + "/"
				decryptedCount++
			}
		} else {
			seg += "/"
		}
		samples = append(samples, seg)
	}
	for _, obj := range out.Contents {
		seg := strings.TrimPrefix(aws.ToString(obj.Key), prefix)
		if seg == "" || strings.HasSuffix(seg, "/") {
			continue
		}
		if rt.cipher != nil {
			if dec, decErr := rt.cipher.DecryptFileSegment(seg); decErr == nil {
				seg = dec
				decryptedCount++
			}
		}
		samples = append(samples, seg)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"entries_found":   len(out.CommonPrefixes) + len(out.Contents),
		"decrypted_count": decryptedCount,
		"samples":         samples,
	})
}

// GET /info (loopback helper only) — returns non-secret S3 metadata for artex-s3.
func (s *Server) s3HelperInfo(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bucket":            rt.cfg.Bucket,
		"prefix":            rt.cfg.Prefix,
		"region":            rt.cfg.Region,
		"crypt_enabled":     rt.cfg.CryptEnabled,
		"force_path_style":  rt.cfg.ForcePathStyle,
		"tor_for_uploads":   rt.cfg.TorForUploads,
		"tor_for_downloads": rt.cfg.TorForDownloads,
	})
}

// GET /head?path=<rel> (loopback helper) — checks object existence and decrypted size.
func (s *Server) s3Head(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := sanitizeS3RelPath(r.URL.Query().Get("path"))
	if err != nil || rel == "" {
		writeErr(w, http.StatusBadRequest, "valid file path is required")
		return
	}
	key, err := rt.buildKey(rel, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := rt.client.HeadObject(r.Context(), &s3.HeadObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		var respErr *awshttp.ResponseError
		var notFound *types.NotFound
		if (errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotFound) || errors.As(err, &notFound) {
			writeJSON(w, http.StatusOK, map[string]any{"exists": false, "path": rel})
			return
		}
		writeErr(w, http.StatusBadGateway, "S3 head failed: "+err.Error())
		return
	}
	size := aws.ToInt64(out.ContentLength)
	if rt.cipher != nil {
		if plainSize, szErr := rclonecrypt.DecryptedSize(size); szErr == nil {
			size = plainSize
		}
	}
	var mtime int64
	if out.LastModified != nil {
		mtime = out.LastModified.UnixMilli()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exists": true,
		"path":   rel,
		"size":   size,
		"mtime":  mtime,
		"etag":   strings.Trim(aws.ToString(out.ETag), `"`),
	})
}

func (rt *s3Runtime) decryptRelKey(rawRel string) string {
	if rt.cipher == nil || rawRel == "" {
		return rawRel
	}
	segs := strings.Split(rawRel, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if i < len(segs)-1 {
			if dec, err := rt.cipher.DecryptDirSegment(seg); err == nil && dec != "" {
				segs[i] = dec
			}
		} else {
			if dec, err := rt.cipher.DecryptFileSegment(seg); err == nil && dec != "" {
				segs[i] = dec
			}
		}
	}
	return strings.Join(segs, "/")
}

// GET /api/s3/list?path=<rel>[&recursive=true]
func (s *Server) s3List(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := sanitizeS3RelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	prefix, err := rt.buildKey(rel, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	recParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("recursive")))
	recursive := recParam == "1" || recParam == "true"
	maxEntries := s3ListMaxEntries
	if recursive {
		maxEntries = s3RecursiveListMaxEntries
	}

	entries := make([]wsEntry, 0, 64)
	seen := make(map[string]bool)
	var token *string
	truncated := false

	for len(entries) < maxEntries {
		input := &s3.ListObjectsV2Input{
			Bucket:            aws.String(rt.cfg.Bucket),
			Prefix:            aws.String(prefix),
			MaxKeys:           aws.Int32(1000),
			ContinuationToken: token,
		}
		if !recursive {
			input.Delimiter = aws.String("/")
		}
		out, err := rt.client.ListObjectsV2(r.Context(), input)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "S3 list failed: "+err.Error())
			return
		}

		for _, cp := range out.CommonPrefixes {
			rawName := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), prefix), "/")
			if rawName == "" {
				continue
			}
			name := rawName
			if rt.cipher != nil {
				if dec, decErr := rt.cipher.DecryptDirSegment(rawName); decErr == nil && dec != "" {
					name = dec
				}
			}
			entryPath := name
			if rel != "" {
				entryPath = rel + "/" + name
			}
			if seen["d:"+entryPath] {
				continue
			}
			seen["d:"+entryPath] = true
			entries = append(entries, wsEntry{
				Name: name,
				Path: entryPath,
				Dir:  true,
			})
		}

		for _, obj := range out.Contents {
			rawKey := aws.ToString(obj.Key)
			rawName := strings.TrimPrefix(rawKey, prefix)
			if rawName == "" || strings.HasSuffix(rawName, "/") {
				continue
			}
			size := aws.ToInt64(obj.Size)
			if rt.cipher != nil {
				if plainSize, szErr := rclonecrypt.DecryptedSize(size); szErr == nil {
					size = plainSize
				}
			}
			var decRel, name string
			if recursive {
				decRel = rt.decryptRelKey(rawName)
				name = path.Base(decRel)
			} else {
				name = rawName
				if rt.cipher != nil {
					if dec, decErr := rt.cipher.DecryptFileSegment(rawName); decErr == nil && dec != "" {
						name = dec
					}
				}
				decRel = name
			}
			entryPath := decRel
			if rel != "" {
				entryPath = rel + "/" + decRel
			}
			if seen["f:"+entryPath] {
				continue
			}
			seen["f:"+entryPath] = true
			var mtime int64
			if obj.LastModified != nil {
				mtime = obj.LastModified.UnixMilli()
			}
			entries = append(entries, wsEntry{
				Name:  name,
				Path:  entryPath,
				Dir:   false,
				Size:  size,
				MTime: mtime,
			})
			if len(entries) >= maxEntries {
				truncated = aws.ToBool(out.IsTruncated)
				break
			}
		}

		if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
			break
		}
		if len(entries) >= maxEntries {
			truncated = true
			break
		}
		token = out.NextContinuationToken
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		if recursive {
			return entries[i].Path < entries[j].Path
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})

	resp := map[string]any{
		"path":    rel,
		"entries": entries,
	}
	if recursive {
		resp["recursive"] = true
		resp["truncated"] = truncated
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/s3/read?path=<rel> — reads and decrypts up to 2 MiB on demand.
func (s *Server) s3Read(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := sanitizeS3RelPath(r.URL.Query().Get("path"))
	if err != nil || rel == "" {
		writeErr(w, http.StatusBadRequest, "valid file path is required")
		return
	}
	key, err := rt.buildKey(rel, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	head, err := rt.client.HeadObject(r.Context(), &s3.HeadObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "object not found: "+err.Error())
		return
	}
	encSize := aws.ToInt64(head.ContentLength)
	plainSize := encSize
	if rt.cipher != nil {
		if ps, szErr := rclonecrypt.DecryptedSize(encSize); szErr == nil {
			plainSize = ps
		}
	}
	if plainSize > s3ReadMaxBytes {
		writeJSON(w, http.StatusOK, map[string]any{
			"path":      rel,
			"size":      plainSize,
			"too_large": true,
		})
		return
	}

	obj, err := rt.client.GetObject(r.Context(), &s3.GetObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "S3 read failed: "+err.Error())
		return
	}
	defer obj.Body.Close()

	var reader io.Reader = obj.Body
	if rt.cipher != nil {
		dec, decErr := rt.cipher.DecryptReader(obj.Body)
		if decErr != nil {
			writeErr(w, http.StatusBadGateway, "rclone decrypt failed: "+decErr.Error())
			return
		}
		reader = dec
	}

	data, err := io.ReadAll(io.LimitReader(reader, s3ReadMaxBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "read failed: "+err.Error())
		return
	}
	if int64(len(data)) > s3ReadMaxBytes {
		writeJSON(w, http.StatusOK, map[string]any{
			"path":      rel,
			"size":      plainSize,
			"too_large": true,
		})
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, http.StatusOK, map[string]any{
			"path":   rel,
			"size":   int64(len(data)),
			"binary": true,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"path":    rel,
		"size":    int64(len(data)),
		"content": string(data),
	})
}

func parseSingleByteRange(header string, totalSize int64) (start, end int64, hasRange bool, err error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, totalSize - 1, false, nil
	}
	if !strings.HasPrefix(header, "bytes=") {
		return 0, 0, false, errors.New("unsupported range unit")
	}
	spec := strings.TrimSpace(strings.TrimPrefix(header, "bytes="))
	if strings.Contains(spec, ",") {
		return 0, 0, false, errors.New("multi-range not supported")
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return 0, 0, false, errors.New("invalid range syntax")
	}
	left := strings.TrimSpace(spec[:dash])
	right := strings.TrimSpace(spec[dash+1:])
	if totalSize <= 0 {
		return 0, 0, true, errors.New("range not satisfiable")
	}
	if left == "" {
		// Suffix range: bytes=-N
		suffix, err := strconv.ParseInt(right, 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, true, errors.New("invalid suffix range")
		}
		if suffix >= totalSize {
			return 0, totalSize - 1, true, nil
		}
		return totalSize - suffix, totalSize - 1, true, nil
	}
	start, err = strconv.ParseInt(left, 10, 64)
	if err != nil || start < 0 || start >= totalSize {
		return 0, 0, true, errors.New("range not satisfiable")
	}
	if right == "" {
		end = totalSize - 1
	} else {
		end, err = strconv.ParseInt(right, 10, 64)
		if err != nil || end < start {
			return 0, 0, true, errors.New("invalid range end")
		}
		if end >= totalSize {
			end = totalSize - 1
		}
	}
	return start, end, true, nil
}

// GET /api/s3/download?path=<rel> — streams directly from S3 with on-the-fly
// rclone decryption and HTTP Range support (zero full-file buffering).
func (s *Server) s3Download(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := sanitizeS3RelPath(r.URL.Query().Get("path"))
	if err != nil || rel == "" {
		writeErr(w, http.StatusBadRequest, "valid file path is required")
		return
	}
	key, err := rt.buildKey(rel, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	head, err := rt.client.HeadObject(r.Context(), &s3.HeadObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "object not found")
		return
	}
	encSize := aws.ToInt64(head.ContentLength)
	plainSize := encSize
	if rt.cipher != nil {
		ps, szErr := rclonecrypt.DecryptedSize(encSize)
		if szErr != nil {
			writeErr(w, http.StatusBadGateway, "invalid encrypted object: "+szErr.Error())
			return
		}
		plainSize = ps
	}

	start, end, hasRange, rangeErr := parseSingleByteRange(r.Header.Get("Range"), plainSize)
	if rangeErr != nil {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", plainSize))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	baseName := path.Base(rel)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": baseName}))

	if rt.cipher == nil {
		in := &s3.GetObjectInput{
			Bucket: aws.String(rt.cfg.Bucket),
			Key:    aws.String(key),
		}
		if hasRange {
			in.Range = aws.String(fmt.Sprintf("bytes=%d-%d", start, end))
		}
		obj, err := rt.client.GetObject(r.Context(), in)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "S3 download failed: "+err.Error())
			return
		}
		defer obj.Body.Close()

		if hasRange {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, plainSize))
			w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
			w.WriteHeader(http.StatusPartialContent)
		} else {
			w.Header().Set("Content-Length", strconv.FormatInt(plainSize, 10))
			w.WriteHeader(http.StatusOK)
		}
		_, _ = io.Copy(w, obj.Body)
		return
	}

	// Encrypted download: full stream or exact block-aligned Range stream.
	if !hasRange {
		obj, err := rt.client.GetObject(r.Context(), &s3.GetObjectInput{
			Bucket: aws.String(rt.cfg.Bucket),
			Key:    aws.String(key),
		})
		if err != nil {
			writeErr(w, http.StatusBadGateway, "S3 download failed: "+err.Error())
			return
		}
		defer obj.Body.Close()

		dec, err := rt.cipher.DecryptReader(obj.Body)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "rclone decrypt failed: "+err.Error())
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(plainSize, 10))
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, dec)
		return
	}

	// Range request on encrypted object: read 32-byte header + only the needed encrypted blocks.
	hdrObj, err := rt.client.GetObject(r.Context(), &s3.GetObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
		Range:  aws.String(fmt.Sprintf("bytes=0-%d", rclonecrypt.FileHeaderSize-1)),
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "S3 header read failed: "+err.Error())
		return
	}
	var hdr [rclonecrypt.FileHeaderSize]byte
	_, err = io.ReadFull(hdrObj.Body, hdr[:])
	_ = hdrObj.Body.Close()
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed to read rclone header")
		return
	}
	initNonce, err := rclonecrypt.ParseHeader(hdr[:])
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	startBlock := uint64(start / rclonecrypt.BlockDataSize)
	endBlock := uint64(end / rclonecrypt.BlockDataSize)
	skipInFirst := int(start % rclonecrypt.BlockDataSize)
	encStart := int64(rclonecrypt.FileHeaderSize) + int64(startBlock)*rclonecrypt.BlockSize
	encEnd := int64(rclonecrypt.FileHeaderSize) + int64(endBlock+1)*rclonecrypt.BlockSize - 1
	if encEnd >= encSize {
		encEnd = encSize - 1
	}

	blockObj, err := rt.client.GetObject(r.Context(), &s3.GetObjectInput{
		Bucket: aws.String(rt.cfg.Bucket),
		Key:    aws.String(key),
		Range:  aws.String(fmt.Sprintf("bytes=%d-%d", encStart, encEnd)),
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "S3 range read failed: "+err.Error())
		return
	}
	defer blockObj.Body.Close()

	wantLen := end - start + 1
	decRange := rt.cipher.DecryptRangeReader(initNonce, startBlock, skipInFirst, wantLen, blockObj.Body)
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, plainSize))
	w.Header().Set("Content-Length", strconv.FormatInt(wantLen, 10))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = io.Copy(w, decRange)
}

// PUT/POST /api/s3/stream?path=<rel> — streams raw request body directly into
// S3 Multipart Upload with on-the-fly rclone crypt encryption (zero local disk).
func (s *Server) s3StreamUpload(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := sanitizeS3RelPath(r.URL.Query().Get("path"))
	if err != nil || rel == "" {
		writeErr(w, http.StatusBadRequest, "valid destination path is required")
		return
	}
	n, err := rt.UploadStream(r.Context(), rel, r.Body)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": rel, "bytes_uploaded": n})
}

// POST /api/s3/upload — multipart upload to S3 (streams through Multipart Upload
// and encrypts on the fly when rclone crypt is enabled).
func (s *Server) s3Upload(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid multipart upload: "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	dirRel, err := sanitizeS3RelPath(r.FormValue("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, http.StatusBadRequest, "no files provided")
		return
	}

	uploaded := 0
	for _, fh := range files {
		name := path.Base(strings.ReplaceAll(fh.Filename, "\\", "/"))
		if name == "" || name == "." || name == ".." {
			continue
		}
		fileRel := name
		if dirRel != "" {
			fileRel = dirRel + "/" + name
		}
		f, err := fh.Open()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_, upErr := rt.UploadStream(r.Context(), fileRel, f)
		_ = f.Close()
		if upErr != nil {
			writeErr(w, http.StatusBadGateway, upErr.Error())
			return
		}
		uploaded++
	}

	writeJSON(w, http.StatusOK, map[string]any{"uploaded": uploaded})
}

// DELETE /api/s3/delete?path=<rel>&dir=<true|false>
func (s *Server) s3Delete(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, err := sanitizeS3RelPath(r.URL.Query().Get("path"))
	if err != nil || rel == "" {
		writeErr(w, http.StatusBadRequest, "valid path is required")
		return
	}
	isDir := r.URL.Query().Get("dir") == "true"

	if !isDir {
		key, err := rt.buildKey(rel, false)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, err := rt.client.DeleteObject(r.Context(), &s3.DeleteObjectInput{
			Bucket: aws.String(rt.cfg.Bucket),
			Key:    aws.String(key),
		}); err != nil {
			writeErr(w, http.StatusBadGateway, "S3 delete failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// Delete all objects under folder prefix.
	prefix, err := rt.buildKey(rel, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var token *string
	for {
		out, err := rt.client.ListObjectsV2(r.Context(), &s3.ListObjectsV2Input{
			Bucket:            aws.String(rt.cfg.Bucket),
			Prefix:            aws.String(prefix),
			MaxKeys:           aws.Int32(1000),
			ContinuationToken: token,
		})
		if err != nil {
			writeErr(w, http.StatusBadGateway, "S3 list for delete failed: "+err.Error())
			return
		}
		if len(out.Contents) > 0 {
			objs := make([]types.ObjectIdentifier, 0, len(out.Contents))
			for _, o := range out.Contents {
				objs = append(objs, types.ObjectIdentifier{Key: o.Key})
			}
			if _, err := rt.client.DeleteObjects(r.Context(), &s3.DeleteObjectsInput{
				Bucket: aws.String(rt.cfg.Bucket),
				Delete: &types.Delete{Objects: objs, Quiet: aws.Bool(true)},
			}); err != nil {
				writeErr(w, http.StatusBadGateway, "S3 batch delete failed: "+err.Error())
				return
			}
		}
		if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
			break
		}
		token = out.NextContinuationToken
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
