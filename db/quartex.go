package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/qai"
)

// QUARTEX (Quantum AI) persistence. Provider credentials are sealed with the
// same AES-256-GCM envelope as LLM profile keys (see secrets.go); job payloads
// are stored as JSONB so every quantum operation is auditable after a restart.

const qaiProviderCols = `id,name,vendor,COALESCE(base_url,''),COALESCE(api_key_hint,''),COALESCE(region,''),COALESCE(project,''),COALESCE(backend,''),COALESCE(model,''),COALESCE(proxy,''),COALESCE(options,'{}'::jsonb),enabled,priority,active`

func scanQAIProvider(sc interface{ Scan(...any) error }, into *string, p *qai.ProviderConfig) error {
	var opts []byte
	err := sc.Scan(&p.ID, &p.Name, &p.Vendor, &p.BaseURL, into, &p.Region, &p.Project, &p.Backend, &p.Model, &p.Proxy, &opts, &p.Enabled, &p.Priority, &p.Active)
	if err != nil {
		return err
	}
	if len(opts) > 0 {
		_ = json.Unmarshal(opts, &p.Options)
	}
	if p.Options == nil {
		p.Options = map[string]string{}
	}
	if into == &p.APIKey {
		p.APIKey, err = openSecret(colQAIKey, p.APIKey)
	}
	return err
}

// ListQAIProviders implements qai.ProviderStore.
func (d *DB) ListQAIProviders() ([]qai.ProviderConfig, error) {
	rows, err := d.Query(`SELECT ` + qaiProviderCols + ` FROM qai_providers ORDER BY priority DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []qai.ProviderConfig
	for rows.Next() {
		var p qai.ProviderConfig
		if err := scanQAIProvider(rows, &p.APIKeyHint, &p); err != nil {
			return nil, err
		}
		p.Timeout = 120 * time.Second
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetQAIProvider loads one provider including its decrypted credential.
func (d *DB) GetQAIProvider(id int64) (*qai.ProviderConfig, error) {
	var p qai.ProviderConfig
	err := scanQAIProvider(d.QueryRow(`SELECT `+qaiProviderCols+` FROM qai_providers WHERE id=$1`, id), &p.APIKeyHint, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var enc string
	if err := d.QueryRow(`SELECT COALESCE(api_key,'') FROM qai_providers WHERE id=$1`, id).Scan(&enc); err != nil {
		return nil, err
	}
	p.APIKey, err = openSecret(colQAIKey, enc)
	if err != nil {
		return nil, err
	}
	p.Timeout = 120 * time.Second
	return &p, nil
}

// SaveQAIProvider inserts (ID<=0) or updates a QAI provider. An empty APIKey
// on update keeps the stored credential.
func (d *DB) SaveQAIProvider(p *qai.ProviderConfig) (int64, error) {
	if p.Options == nil {
		p.Options = map[string]string{}
	}
	opts, err := json.Marshal(p.Options)
	if err != nil {
		return 0, err
	}
	key, err := sealSecret(colQAIKey, strings.TrimSpace(p.APIKey))
	if err != nil {
		return 0, err
	}
	hint := qai.Hint(p.APIKey)
	if p.ID <= 0 {
		var id int64
		err = d.QueryRow(`INSERT INTO qai_providers(name,vendor,base_url,api_key,api_key_hint,region,project,backend,model,proxy,options,enabled,priority,active)
VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14) RETURNING id`,
			strings.TrimSpace(p.Name), string(p.Vendor), strings.TrimSpace(p.BaseURL), key, hint,
			p.Region, p.Project, p.Backend, p.Model, p.Proxy, string(opts), p.Enabled, p.Priority, p.Active).Scan(&id)
		return id, err
	}
	if p.ClearAPIKey {
		_, err = d.Exec(`UPDATE qai_providers SET name=$1,vendor=$2,base_url=$3,api_key=NULL,api_key_hint='',region=$4,project=$5,backend=$6,model=$7,proxy=$8,options=$9::jsonb,enabled=$10,priority=$11,active=$12 WHERE id=$13`,
			p.Name, string(p.Vendor), p.BaseURL, p.Region, p.Project, p.Backend, p.Model, p.Proxy, string(opts), p.Enabled, p.Priority, p.Active, p.ID)
	} else if p.APIKey == "" {
		_, err = d.Exec(`UPDATE qai_providers SET name=$1,vendor=$2,base_url=$3,region=$4,project=$5,backend=$6,model=$7,proxy=$8,options=$9::jsonb,enabled=$10,priority=$11,active=$12 WHERE id=$13`,
			p.Name, string(p.Vendor), p.BaseURL, p.Region, p.Project, p.Backend, p.Model, p.Proxy, string(opts), p.Enabled, p.Priority, p.Active, p.ID)
	} else {
		_, err = d.Exec(`UPDATE qai_providers SET name=$1,vendor=$2,base_url=$3,api_key=$4,api_key_hint=$5,region=$6,project=$7,backend=$8,model=$9,proxy=$10,options=$11::jsonb,enabled=$12,priority=$13,active=$14 WHERE id=$15`,
			p.Name, string(p.Vendor), p.BaseURL, key, hint, p.Region, p.Project, p.Backend, p.Model, p.Proxy, string(opts), p.Enabled, p.Priority, p.Active, p.ID)
	}
	return p.ID, err
}

// DeleteQAIProvider removes one provider and its job history.
func (d *DB) DeleteQAIProvider(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM qai_jobs WHERE provider_id=$1`, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM qai_providers WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("QAI provider %d not found", id)
	}
	return tx.Commit()
}

// SetActiveQAIProvider marks exactly one provider active.
func (d *DB) SetActiveQAIProvider(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE qai_providers SET active=false WHERE active`); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE qai_providers SET active=true WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("QAI provider %d not found", id)
	}
	return tx.Commit()
}

func scanQAIJob(sc interface{ Scan(...any) error }, j *qai.Job) error {
	var req, res []byte
	var created, updated time.Time
	err := sc.Scan(&j.ID, &j.ProviderID, &j.Vendor, &j.Kind, &j.ExternalID, &j.State, &req, &res, &j.Error, &created, &updated)
	if err != nil {
		return err
	}
	j.Request, j.Result = req, res
	j.CreatedAt, j.UpdatedAt = created, updated
	return nil
}

const qaiJobCols = `id,provider_id,vendor,kind,external_id,state,COALESCE(request,'{}'::jsonb),COALESCE(result,'{}'::jsonb),COALESCE(error,''),created_at,updated_at`

// CreateQAIJob implements qai.ProviderStore. A negative in-memory id means
// "insert"; the database assigns the real id back into the job.
func (d *DB) CreateQAIJob(j *qai.Job) error {
	if j.ID > 0 {
		j.ID = 0
	}
	if len(j.Request) == 0 {
		j.Request = []byte("{}")
	}
	err := d.QueryRow(`INSERT INTO qai_jobs(provider_id,vendor,kind,external_id,state,request,result,error)
VALUES (CASE WHEN $1 > 0 THEN $1 ELSE NULL END,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8) RETURNING id`,
		j.ProviderID, string(j.Vendor), string(j.Kind), j.ExternalID, string(j.State), string(j.Request), string(j.Result), j.Error).Scan(&j.ID)
	if err != nil {
		return err
	}
	j.CreatedAt, j.UpdatedAt = time.Now(), time.Now()
	return nil
}

// UpdateQAIJob implements qai.ProviderStore.
func (d *DB) UpdateQAIJob(j *qai.Job) error {
	if j.ID <= 0 {
		return fmt.Errorf("cannot update a QAI job without an id")
	}
	_, err := d.Exec(`UPDATE qai_jobs SET vendor=$2,kind=$3,external_id=$4,state=$5,request=$6::jsonb,result=$7::jsonb,error=$8,updated_at=now() WHERE id=$1`,
		j.ID, string(j.Vendor), string(j.Kind), j.ExternalID, string(j.State), string(j.Request), string(j.Result), j.Error)
	return err
}

// GetQAIJob implements qai.ProviderStore.
func (d *DB) GetQAIJob(id int64) (*qai.Job, error) {
	var j qai.Job
	err := scanQAIJob(d.QueryRow(`SELECT `+qaiJobCols+` FROM qai_jobs WHERE id=$1`, id), &j)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("QAI job %d not found", id)
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// ListQAIJobs implements qai.ProviderStore.
func (d *DB) ListQAIJobs(limit int) ([]qai.Job, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT `+qaiJobCols+` FROM qai_jobs ORDER BY created_at DESC,id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []qai.Job
	for rows.Next() {
		var j qai.Job
		if err := scanQAIJob(rows, &j); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
