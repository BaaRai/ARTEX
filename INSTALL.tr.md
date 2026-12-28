# ARTEX Kurulumu

[English](INSTALL.md) · [Bahasa Indonesia](INSTALL.id.md) · [日本語](INSTALL.ja.md) · [Русский](INSTALL.ru.md) · **Türkçe**

ARTEX kendi sunucunuzda barındırılır (self-hosted). Desteklenen kurulum, ARTEX ve PostgreSQL'i birlikte başlatan Docker Compose'dur. Keşif için bir LLM API anahtarına ihtiyacınız vardır, ancak konsol anahtar olmadan da başlar ve daha sonra arayüzden ekleyebilirsiniz.

| Yöntem | Gereksinimler | Ne zaman kullanılır |
| --- | --- | --- |
| Tek tıkla betik | Compose v2'li Docker veya Go 1.26 ve Node 22 | Betiğin Docker'ı veya yerel derlemeyi seçmesini istediğinizde |
| Docker Compose | Docker Engine 24+ veya Docker Desktop, Compose v2, buildx | Her adımı görmek ve kontrol etmek istediğinizde |
| Hazır ikili dosya veya kaynaktan derleme | Go 1.26, Node 22, mevcut bir PostgreSQL, root olarak başlatılan Linux | Docker çalıştıramadığınızda veya tek bir ikili dosya istediğinizde |

## Gereksinimler

- Compose v2 eklentisi ve buildx eklentisi ile Docker Engine. Docker Desktop ikisini de içerir. buildx eksik olduğunda checkout derlemesi `failed to parse platform` hatasıyla durur.
- API soketine Unix soketi olarak erişilebildiğinde rootless Podman konteyner motoru olarak çalışır. Runner konteyneri içinde her zaman `/var/run/docker.sock` adresine bağlanır ve Compose ana bilgisayar tarafını `ARTEX_DOCKER_SOCK` üzerinden bağlar; `install.sh` ve `update.sh` rootless Podman soketini (`podman info`) çözümler, doğrular ve `.env` dosyasına yazar. Başka bir motor yolu için `ARTEX_DOCKER_SOCK` değerini kendiniz ayarlayın. Rootless Podman altında görev ağları, cgroup sınırları ve port yayımlama henüz doğrulanmamıştır (#742); bu nedenle betikler tam destek iddia etmek yerine uyarı verir.
- Compose dosyaları tarafından PostgreSQL 16 başlatılır. Yerel bir ikili dosya veya tek başına bir konteyner mevcut bir veritabanı gerektirir.
- Keşif için Anthropic veya OpenAI uyumlu bir API anahtarı. `.env` dosyasında veya daha sonra **System, LLM** bölümünde ayarlanabilir.
- Ana bilgisayarda 8787 (konsol) ve 8788 (kayıt proxy'si) portlarının boş olması.

## Seçenek 1: Tek tıkla betik, önerilen

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

**1) all-Docker** seçeneğini seçin. Betik `.env` dosyasını oluşturur, yığını başlatır ve URL'yi yazdırır. Desteklenen Linux dağıtımlarında Docker'ı da kurabilir.

<http://localhost:8787> adresini açın. İlk ziyarette `/setup`, başlangıçta yazdırılan tek seferlik kurulum token'ını sorar:

```bash
docker compose logs artex | grep "Setup token"
```

## Seçenek 2: Manuel Docker Compose

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
[ -f .env ] || cp .env.example .env   # POSTGRES_PASSWORD ve isteğe bağlı bir LLM anahtarı ayarlayın
# ARTEX_RUNNER_TOKEN değerini de ayarlayın: boşken Compose başlamayı reddeder
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

`ARTEX_RUNNER_TOKEN`, `.env.example` içinde kasıtlı olarak boştur: panel ve runner tarafından paylaşılan bir sırdır, bu nedenle her kurulumun kendi değerine ihtiyacı vardır. İlk `docker compose` komutundan önce `openssl rand -hex 32` çıktısını `ARTEX_RUNNER_TOKEN=` sonrasına yapıştırın. `cp` ve `openssl` komutlarının eksik olabileceği PowerShell'de aynı iki adım şöyledir:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # mevcut .env dosyasını korur
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # çıktıyı ARTEX_RUNNER_TOKEN= sonrasına yapıştırın
```

İki derleme komutu da gereklidir: `artex-worker` ve `artex-egress-proxy`, runner'ın görev başına örneklediği yalnızca-derleme (build-only) servisleridir ve düz bir `docker compose up -d --build` bunları atlar (ilk görev daha sonra `No such image: artex-egress-proxy:local`, #900 hatasıyla başarısız olur).

<http://localhost:8787> adresini açın, kurulum token'ını yapıştırın ve konsol parolasını seçin.

Yığını kontrol edin:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` oturum olmadan `{"ok":true}` yanıtını verir. `docker compose port` çıktısı `127.0.0.1:8787` göstermelidir.

### Windows ve macOS'ta Docker Desktop

Docker Desktop, ana bilgisayar bind mount'larını ajan izolasyonu kendi kendine testini (self-test) bozacak şekilde sunar; bu nedenle `artex` konteyneri `self-test failed` hatasıyla döngüsel olarak yeniden başlayabilir. Adlandırılmış birim (named-volume) dosyasını katmanlayın:

```bash
# Bu checkout dizininden — build-only sandbox imajları açıkça derlenmelidir (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Sonraki komutlar (`logs`, `up -d artex`, `down`) için de aynı `-f` çiftini kullanın. Windows'ta `./install.sh` (Git Bash), `.env` içinde `COMPOSE_FILE` ayarlayarak katmanı kendisi ekler; sonraki `docker compose` komutları ve `./update.sh` bunu kullanır. `./keys` zaten bir bind-mount kurulumunun anahtarlarını tutuyorsa `COMPOSE_FILE` ayarlanmadan bırakılır: birimleri aşağıdaki README bölümünde açıklandığı gibi tohumlayın (seed), ardından ayarlayın. `/mnt/c` altındaki depo ile WSL2 içindeki Docker Engine de aynı soruna sahiptir: katmanı kullanın veya checkout'u WSL2 yerel dosya sistemine taşıyın. Mevcut bir `keys` ve `data` dizininin taşınması için [Windows ve macOS'ta Docker Desktop](README.md#docker-desktop-on-windows-and-macos) README bölümüne bakın.

### Başka bir makineden erişim

Konsol varsayılan olarak `127.0.0.1` adresine bağlanır. ARTEX WSL'de çalışırken Windows'tan, uzak bir sunucudan veya başka bir ana bilgisayardan erişmek için loopback bağlamasını koruyup tünel kullanın:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

ardından makinenizde <http://localhost:8787> adresini açın veya kasıtlı olarak dışarı açın:

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

Yalnızca bir güvenlik duvarı veya ters proxy arkasında dışarı açın. Kurulum token'ı ilk çalıştırma sahiplenmesini korur, sonrasında konsolu korumaz.

## Diğer kurulum yolları

- Hazır ikili dosyalar ve sürüm arşivleri: [Kurulum](README.md#installation) seçenek 3 ve 5'e bakın.
- İkili dosyayı kaynaktan derleme: aynı bölümdeki seçenek 4'e bakın.
- Hazır GHCR imajları: `0.7.1` ve sonrası yayımlanmıştır ve anonim olarak çekilebilir; [Hazır imajdan Compose yığını](README.md#compose-stack-from-the-prebuilt-image) bölümüne bakın.
- Kubernetes: [`deploy/helm/artex`](deploy/helm/artex/README.md) içindeki Helm chart'ı paneli, PostgreSQL'i ve Kubernetes arka ucuyla sandbox runner'ı çalıştırır: her görev kendi pod'larında çalışır ve konteyner çalışma zamanı soketi bağlanmaz. Kubernetes 1.31 veya üzeri, NetworkPolicy uygulayan bir CNI ve 0.7.2 veya üzeri imajlar gerektirir.

## Sorun Giderme

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

`.env` eksik olduğu veya `ARTEX_RUNNER_TOKEN=` satırı boş olduğu için Compose herhangi bir şey derlemeden veya başlatmadan durur. `.env.example` token içermez ve yalnızca `install.sh` ile `update.sh` bir tane üretir. Compose'u checkout dizininden çalıştırın, yoksa `.env` oluşturun ve Windows için PowerShell komutlarını da içeren [Seçenek 2](#seçenek-2-manuel-docker-compose) bölümünde gösterildiği gibi token'ı ayarlayın. Yazdırılan değerin kendisini yapıştırın: Compose `.env` içinde bulduğu hiçbir komutu çalıştırmaz, bu nedenle `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` gibi bir satır başlangıçta reddedilir.

`.env` bir token içeriyor ve mesaj devam ediyorsa kabuğun kendi boş `ARTEX_RUNNER_TOKEN` değişkeni vardır ve Compose `.env` dosyasından önce kabuğu okur. `unset ARTEX_RUNNER_TOKEN` veya PowerShell'de `Remove-Item Env:ARTEX_RUNNER_TOKEN` ile kaldırın.

### `http://localhost:8787` yanıt vermiyor

1. `docker compose ps` çıktısı `postgres` ve `artex` servislerini yeniden başlıyor değil, çalışıyor (running) olarak göstermelidir.
2. `docker compose port artex 8787` bir eşleme göstermelidir. Hiçbir şey yazdırmıyorsa yanlış Compose dosyasını başlattınız veya bir geçersiz kılma portları kaldırdı.
3. Docker ana bilgisayarında `curl -sS http://127.0.0.1:8787/api/health` çalıştırın. `{"ok":true}` döndürürse ARTEX çalışıyordur ve sorun ağda veya tarayıcıdadır.
4. Başlangıç günlüğünü okuyun: `docker compose logs --tail=120 artex`. Kurulum token'ını paylaşmayın.
5. Tarayıcı Docker ana bilgisayarında değilse [Başka bir makineden erişim](#başka-bir-makineden-erişim) bölümüne bakın.

### `artex` konteyneri döngüsel olarak yeniden başlıyor

Günlüklerde `self-test failed` veya `crash` arayın. Docker Desktop'ta veya `/mnt/c` üzerindeki WSL2 içindeki Docker Engine'de [Desktop katmanını](#windows-ve-macosta-docker-desktop) kullanın. Yerel Linux'ta `./data`, `./keys` ve `./skills` dizinlerinin Windows veya 9p bağlaması değil, POSIX sahipliğini uygulayan bir dosya sisteminde olduğunu kontrol edin.

### SELinux `./data`, `./keys` veya `./skills` erişimini reddediyor

SELinux'un zorlayıcı (enforcing) olduğu Fedora, RHEL, Rocky veya Alma'da bir bind mount etiket gerektirir. Yalnızca ARTEX konteynerinin anahtarları okuyabilmesi için `./data` ve `./keys` dizinlerine özel `:Z` etiketleri ve sandbox worker'ların da okuduğu `./skills` dizinine paylaşılan `:z` etiketi uygulayan isteğe bağlı katmanı ekleyin:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

`./data` veya `./keys` için `:z` eklemeyin: paylaşılan bir etiket ana bilgisayardaki diğer konteynerlerin şifreleme anahtarlarını okumasına izin verir. Aynı nedenle sırları `./skills` dışında tutun. Paylaşılan etiket ayrıca dosya izinlerinin izin verdiği yerlerde diğer konteynerlerdeki süreçlerin `./skills` dizinine yazmasına da izin verir.

`./skills` içindeki bir dosya yine de sandbox worker'ların okuyamayacağı bir etiketle kalabilir. Panelde oluşturulan bir beceri (yeni bir beceri veya içindeki yeni bir dosya) panel konteynerinin özel etiketini alabilir ve ana bilgisayarda `./skills` içine taşınan bir dosya önceki etiketini korur (`mv` ve `cp -a` ile mevcut bir dosyanın üzerine kopyalamak da korur; yalnızca orada oluşturulan veya oraya kopyalanan yeni bir dosya paylaşılan etiketi alır). Bir konteyneri yeniden başlatmak bunu güvenilir şekilde düzeltmez: Podman zaten yeniden etiketlediği bir birimi yeniden etiketlemeyi atlar. Ana bilgisayarda ağacı yeniden etiketleyin (`-H`, sembolik bağlantıysa `./skills` bağlantısını izler), ardından dosyaların `container_file_t:s0` gösterdiğini doğrulayın:

```bash
sudo chcon -R -H -t container_file_t -l s0 ./skills
ls -RZ ./skills/
```

### `docker buildx version` başarısız oluyor

buildx eklentisini kurun:

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- Colima ile macOS: `brew install docker-buildx`

### Yerel bir derleme `agent isolation self-test failed` ile duruyor

Docker dışında başlatılan bir ikili dosya (`./install.sh` seçenek 2, `./start.sh`, `./artex`) ajan süreçlerini ayrıcalıksız bir yürütücü (uid 10001) olarak çalıştırır ve bu izolasyon kontrol edilemediğinde başlangıç fail-closed olarak durur:

- `the server is not root` veya `the privilege drop is off`: ARTEX'i root olarak başlatın, örneğin `sudo ./start.sh`.
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`: anahtar dizini, sunucunun `0700` yaptığı `artex` ikili dosyasının dizinidir; bu nedenle yürütücü ikili dosyayı çalıştıramaz. Bu checkout'tan yapılan derlemeler varsayılan olarak ikili dosyanın yanındaki `keys/` dizinini kullanır. Daha eski bir derlemede mevcut `jwt.key` ve `secret.key` dosyalarını `keys/` içine taşıdıktan (`secret.key` olmadan depolanan sırlar çözülemez) ve ikili dosyanın dizinine bir kez `chmod 755` uyguladıktan sonra `ARTEX_JWT_KEY_DIR="$PWD/keys"` ile başlatın.

### `fork/exec /usr/bin/bash: no such file or directory`

Ajan Bash aracı komutunuzu çalıştırmadan önce `bash` başlatır, bu nedenle komutunuz hiç çalışmamıştır. Bu bir komut hatası değil, ana bilgisayar veya imaj sorunudur. Konteyner içinde veya ana bilgisayarda:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

Eksikse bash kurun (Debian/Ubuntu'da `apt-get install -y bash`, Alpine'da `apk add bash`). Yalnızca `/bin/bash` varsa root olarak `ln -s /bin/bash /usr/bin/bash` ile beklenen yolu oluşturun veya bash içeren resmi Docker imajını kullanın. Düzeltmeden sonra ARTEX'i yeniden başlatın.

### Sağ üstte `dev` yazıyor

`dev`, farklı bir dal değil, derlemenin sürüm damgası taşımadığı anlamına gelir. Güncel `main` üzerinde `install.sh` veya `update.sh` ile derlenen bir checkout, `git describe` üzerinden `ARTEX_VERSION` ve `git rev-parse HEAD` üzerinden `ARTEX_REVISION` damgalar. Daha eski bir yerel derlemeyi tanımlamak için derlendiği checkout içinde `git describe --tags --always --dirty` veya `git rev-parse HEAD` çalıştırın. Checkout yoksa kalan tek tanımlayıcılar imaj kimliği ve derleme tarihidir.

### 8787 veya 8788 portu zaten ayrılmış

Portu kullanan süreci durdurun (`ss -ltnp | grep 8787`) veya `docker-compose.yml` içindeki eşlemenin ana bilgisayar tarafını değiştirin. Konteyner tarafı 8787 olarak kalır.

### Kurulum token'ını kaybettim

Token başlangıçta yazdırılır. Mevcut konteyner günlüğünden tekrar okuyun:

```bash
docker compose logs artex | grep -i "setup token"
```

İlk çalıştırma kurulumu zaten tamamlandıysa bunun yerine konsol parolasını kullanın. Yığını yeniden başlatmak mevcut parolayı sıfırlamaz.

### GHCR imajı çekilemiyor

`ghcr.io/baarai/artex:0.7.1` GHCR kimlik bilgileri olmadan çekilir. `denied` hatası etiketin yanlış yazıldığı veya ilk yayımdan önce olduğu anlamına gelir: `ARTEX_IMAGE_TAG` değerini yayımlanmış bir etikete (`0.7.1` veya `latest`) ayarlayın ya da [Seçenek 2](#seçenek-2-manuel-docker-compose) içindeki checkout derlemesini kullanın.

## Güncelleme ve yedekleme

Bir checkout derlemesini `./update.sh` ile güncelleyin veya `git pull` sonrasında [Seçenek 2](#seçenek-2-manuel-docker-compose) içindeki iki `docker compose … build` komutuyla imajları yeniden derleyip (`--profile build-only` görev başına sandbox imajlarını da yeniden derler) `docker compose up -d` çalıştırın. PostgreSQL, `./data` ve `./keys` dizinlerini yedekleyin: [Yedeklemeler](README.md#backups) bölümüne bakın. `keys/secret.key` olmadan alınan bir veritabanı yedeği şifrelenmiş sırları geri yükleyemez.

## Yardım alma

İşletim sisteminiz, Docker kurulumunuz, kurulum yönteminiz, `docker compose ps` çıktısı, tam hata ve son 120 günlük satırı ile bir kurulum issue'su açın. Önce kurulum token'ını, parolaları, API anahtarlarını ve hedef verilerini temizleyin. Issue formu bu alanları ister.
