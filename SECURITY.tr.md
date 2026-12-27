# Güvenlik Politikası

[English](SECURITY.md) · [日本語](SECURITY.ja.md) · [Русский](SECURITY.ru.md) · **Türkçe**

## Desteklenen Sürümler

ARTEX otonom bir sızma testi aracıdır. Güvenlik düzeltmeleri yalnızca en son resmi sürüm hattı için sağlanır. `main` dalı kararlı bir sürüm olarak kabul edilmez ve her an değişebilir.

Yalnızca en son sürüm hattı güvenlik düzeltmeleri alır. Eski sürümler düzeltme almaz; lütfen en son sürüme yükseltin.

Notlar:
- Bir güvenlik açığı bildirmeden önce lütfen en son sürüme yükseltin.
- Fork'lar, rastgele commit'lerden alınan özel derlemeler ve değiştirilmiş sürümler resmi destek kapsamında değildir.

## Güvenlik Açığı Bildirme

**Bir güvenlik açığı için herkese açık issue açmayın.**

GitHub'a giriş yapın ve [özel güvenlik açığı bildirim formunu](https://github.com/BaaRai/ARTEX/security/advisories/new) kullanın. Buna deponun **Security and quality** sekmesindeki **Advisories** → **Report a vulnerability** altından da ulaşabilirsiniz. Tek bildirim kanalı budur.

Lütfen şunları ekleyin:
- Güvenlik açığının açıklaması ve beklenen etkisi.
- ARTEX sürümü ve/veya commit hash'i.
- Çalışma ortamı (işletim sistemi, Docker/yerel, PostgreSQL, LLM sağlayıcısı vb.).
- En az yeniden oluşturma adımları (PoC).
- **Hassas verilerden arındırılmış** günlükler, ekran görüntüleri veya örnek trafik.
- Varsa önerilen çözüm.

Gerçek üçüncü taraf verileri, kimlik bilgileri, token'lar, müşteri verileri veya sansürlenmemiş hassas içerik **göndermeyin**.

## Kapsam ve Yetkili Test

ARTEX bir saldırı güvenliği (offensive-security) aracıdır. Yalnızca şunlara karşı test yapın:
- Laboratuvar veya yerel ortamdaki kendi ARTEX kurulumunuz;
- Sahibi olduğunuz sistemler;
- Yazılı olarak açıkça yetkilendirilmiş hedefler (bug bounty, pentest sözleşmesi vb.).

Açık yetki olmadan üçüncü taraf sistemleri test etmek, taramak veya istismar etmek kesinlikle yasaktır. Bu ilkeyi ihlal eden bildirimler işlem yapılmadan kapatılabilir.

## Güvenilen Girdiler ve Kapsam Uygulaması

ARTEX, `ingest_bbot` tarafından okunan tarayıcı çıktı dosyasına (`output.json`) güvenir. Kapsamla ilgili olaylarda taşınan `scope_distance` alanı tarayıcının kendi kararıdır ve olduğu gibi alınır: tarayıcının (kendi `-s`/`--no-scope` yapılandırmasına göre) kapsam içi olarak işaretlediği bir olay, ARTEX'in kural kümesine karşı yeniden kontrol edilmeden kapsam içi kabul edilir.

Varlık ekleme için zorunlu güven sınırı `insert_assets` olup her adayı `EvaluateAssetGate` üzerinden geçirir: engelleme kuralları her zaman uygulanır ve yapılandırıldığında görev izin listesi (allow-list) zorunlu tutulur. Reddedilen bir aday o varlık için `insertion forbidden` hatası olarak döndürülür ve asla eklenmez; böylece görev yürütmeye ulaşamaz. `ingest_bbot` sonucundaki `in_scope_not_asset` farklı bir sayıdır: varlık türü olmayan kapsam içi olaylar (bulgular ve benzerleri).

Kabul edilen boşluk: Bir görevin izin listesi olmadığında uygulanacak izin kuralı yoktur (engelleme kuralları yine çalışır) ve engellenmeyen kapsam içi bir olayda taşınan herhangi bir ana bilgisayar grafiğe varlık olarak girer. Yalnızca tarayıcının kapsam kurallarına güvenen operatörler görev başına bir izin listesi yapılandırmalı veya `output.json` dosyasını ARTEX'e vermeden önce gözden geçirmelidir. Alınan olayları ARTEX'in kendi kural kümesine karşı çapraz kontrol etmek mevcut tarayıcı yapılandırmalarının bu operatörler için anlamını değiştireceğinden, kabul edilen bir güvenlik açığı değil kasıtlı bir tasarım sorusu (#317) olarak ele alınır.

## Dışa Yönelik Model Listeleme (`POST /api/llm/models`)

`POST /api/llm/models`, istekte sağlanan sağlayıcı uç noktasından ve isteğe bağlı HTTP proxy'sinden model listelerini alır. Varsayılan olarak ARTEX yalnızca genel IP adreslerine çözümlenen `http` ve `https` URL'lerine izin verir (loopback, RFC1918 özel ağlar, IPv6 unique-local `fc00::/7`, `169.254.169.254` gibi link-local/bulut meta verileri, belirtilmemiş ve çoklu yayın adresleri, CGNAT `100.64.0.0/10`, kıyaslama aralığı `198.18.0.0/15`, `192.0.0.0/24` ve ayrılmış blok `240.0.0.0/4` engellenir; NAT64 `64:ff9b::/96` veya 6to4 `2002::/16` adresi gömülü IPv4 adresine göre değerlendirilir) ve yönlendirmelerde ile bağlantı (dial) anında aynı kontrolleri uygular. Uç noktadan gelen 200 dışı bir yanıt yalnızca durum koduyla bildirilir; gövdesi döndürülmez. Yerleşik yerel Ollama varsayılanı (`http://127.0.0.1:11434/v1`) yalnızca istek `ollama` sağlayıcısı için `base_url` alanını boş bıraktığında izinlidir.

Yerel ağda veya Docker köprüsünde kendi barındırdığı LLM ağ geçitlerini ya da Ollama'yı çalıştıran operatörler, virgülle ayrılmış tam `host:port` girdilerinden oluşan `ARTEX_LLM_PRIVATE_ENDPOINTS` ile belirli uç noktalara izin verebilir (örneğin, `127.0.0.1:11434,host.docker.internal:11434,192.168.1.10:11434`). `host:port` değeri bir girdiyle eşleşen bir URL loopback veya özel bir adrese ya da `100.64.0.0/10` veya `198.18.0.0/15` içindeki bir adrese (ör. katman ağı, sahte IP çözümleyici) çözümlenebilir; şema kısıtlamaları, link-local/bulut meta veri engelleri, yukarıdaki diğer ayrılmış aralıklar ve yönlendirme doğrulaması ise uygulanmaya devam eder; diğer her şey reddedilir. `ARTEX_LLM_PRIVATE_ENDPOINTS` ayarlanmazsa veya boş bırakılırsa katı yalnızca-genel politikası korunur. `0.0.0.0/8` normalde reddedilir, ancak listelenen bir uç nokta OrbStack'in `host.docker.internal` için verdiği `0.250.250.254` adresine çözümlenebilir.

## Ajan Süreç İzolasyonu

### Yönetim ağı hedefleri

`ARTEX_SANDBOX=required` içindeki görev çıkışı (egress) `100.64.0.0/10` ve `fd7a:115c:a1e0::/48` aralıklarını (IPv4-mapped ve standart NAT64/6to4 biçimleri dahil) reddeder. Tam bir görev CIDR'ı veya `0.0.0.0/0` / `::/0` bile bu aralıkları açamaz. Bu, `sandbox.EgressPolicy` kullanan worker proxy ve panel araçları için geçerlidir; sandbox-off yürütmeye veya harici bir tarayıcı/MCP hizmetine ağ kapsayıcılığı eklemez. Bu hizmetleri kendi ağ politikalarının arkasında tutun.

Bildirim HTTP/SMTP ve Telegram sohbet köprüsü bağlantı anında aynı aralıkları reddeder. Kendi barındırdığınız bir entegrasyon için `ARTEX_NOTIFY_PRIVATE_ENDPOINTS` değerini virgülle ayrılmış tam `host:port` girdilerine ayarlayın, örneğin `relay.example:443,[fd7a:115c:a1e0::42]:8443`. Girdileri ekledikten veya kaldırdıktan sonra paneli güncellenmiş ortamla yeniden başlatın. Compose ile panel konteynerini yeniden oluşturun: `docker compose restart` eski ortamını korur. İstisna ana bilgisayar adları ASCII olmalıdır (uluslararası alan adları için Punycode kullanın) ve büyük/küçük harfe duyarsızdır; sondaki nokta DNS arama davranışını değiştirdiği için eşleşmelidir. Varsayılan portlar dahil portlar zorunludur. IPv6 değişmezleri bir arayüz bölgesi içerebilir, örneğin `[fd7a:115c:a1e0::42%eth0]:443` (URL kodlu `%25` değil, gerçek `%` kullanın). Bölge büyük/küçük harfe duyarlıdır ve tam eşleşmelidir; bölgeli bir girdi bölgesiz adrese veya başka bir arayüze erişim vermez. Geçersiz girdiler hiçbir şey açmaz. Bu ayar yalnızca yönetim aralıklarını açar, loopback/link-local/meta veri hedeflerini açmaz. `ARTEX_NOTIFY_ALLOW_LOCAL` yönetim aralıklarını açmaz. Yapılandırılmış çözümleyiciye DNS çözümlemesi ve mesajlara eklenen pano bağlantıları çalışmaya devam eder.

LLM entegrasyonları ayrı `ARTEX_LLM_PRIVATE_ENDPOINTS` politikasını korur. Hiçbir servis izin listesi görev araçlarına erişim vermez. Yükseltme uygulandıktan sonra önceden kapsamlanmış yönetim ağı hedefleri reddedilecektir.

Yükseltme için etkilenen görev yürütmesini durdurun ve eski worker ile proxy konteynerlerini/Pod'larını sonlandırarak sonlandıklarını doğrulayın; çalışma alanı birimlerini (volume) koruyun. Tüm panel kopyalarını, runner'ı, proxy imajlarını ve Kubernetes chart'ını birlikte yükseltin ve eski panel sürecinin kalmadığını doğrulayın. Yalnızca runner'ı yeniden başlatmak yeterli değildir: Kubernetes önceki imaj ve ortamla canlı proxy'leri benimseyebilir ve Docker kurtarma temizliği başarısız olabilir. Etkilenen görev komutlarını sürdürmeden önce sandbox'larını yeniden oluşturun ve doğrulayın: proxy güncellenmiş imajı kullanmalı ve `ARTEX_NEVER_CIDRS` yukarıda listelenen yönetim aralıklarını ve gömülü biçimleri içermelidir. Kubernetes'te ayrıca görev başına NetworkPolicy'nin bu aralıkları hariç tuttuğunu doğrulayın; Helm kabulü nesne yazımlarını kontrol eder ve mevcut Pod'ları güncellemez. Hazır olma (readiness) tek başına bu reddetmeleri doğrulamaz: bunları kontrollü fikstürlere karşı test edin. Ayrıca görev kapsamı içerse bile bir panel aracının kontrollü bir yönetim hedefini reddettiğini ve eşleşen bir uç nokta istisnası olmadan panel bildiriminin reddedildiğini doğrulayın. Değiştirme veya doğrulama başarısız olursa görevleri durdurulmuş halde tutun.

CGNAT diğer ağlarla paylaşılır; bu aralıklar her tailnet rotasını tanımlamaz. Alt ağ yönlendiricileri başka önekleri açığa çıkarabilir. Özel korumalı CIDR'lar ve göreve özel istisnalar bu ilk politikanın dışındadır; ilgisiz RFC1918 kapsamı ve bildirim davranışı değişmemiştir.

### Yürütücü (Executor) izolasyonu

Sunucu root olarak çalışır, ancak bir ajanın başlattığı süreçler (Bash, etkileşimli kabuk, özel araçlar ve stdio MCP sunucuları) `-exec-uid` ve `-exec-gid` (varsayılan 10001) ile ayarlanan ayrıcalıksız uid ve gid ile çalışır. Yalnızca çalışma dizinleri ve kendi ev dizinleri (`<data>/exec-home`) onlar tarafından yazılabilir. Hiçbir ajan çalışma dizini bir diğerinin üst dizini değildir: ana ajan ve planlayıcı `tasks/<id>/main`, bir worker `tasks/<id>/i<N>`, bir sohbet ise `sessions/<id>` içinde çalışır. Üst dizinleri (`tasks/`, `sessions/` ve `tasks/<id>`) `root:root 0755` şeklindedir, bu nedenle yürütücü orada girdi oluşturamaz, yeniden adlandıramaz veya kaldıramaz ve yalnızca yapraklar yürütücü grubuyla paylaşılır (setgid, 0775); düşürme etkinken sunucu her seviyeyi sembolik bağlantıyı izlemeden oluşturur. `ARTEX_SANDBOX=required` ile `tasks/<id>` aynı zamanda yürütücü uid olarak çalışan görev konteynerlerinin `/workspace` dizinidir: görevin bir ajanı başladığında sunucu onu yürütücü grubuyla root, 3775 (setgid ve sticky) yapar; böylece bir konteyner oraya girdi ekleyebilir ancak bir çalışma dizinini yeniden adlandıramaz veya kaldıramaz. `artex-runner` bir konteyner başlattığında dizini yine o uid'ye verir ve görevin bir sonraki ajanı başlayana kadar süreçleri çalışma dizinlerini de yeniden adlandırabilir. Bu düzenden önce bir görevin doğrudan `tasks/<id>/` altında sahip olduğu girdiler (yüklemeler, ana ajanın oraya yazdığı dosyalar) taşınmaz ve başlangıçta ile arşiv geri yüklemede yürütücü grubuyla tekrar paylaşılır; `tasks/<id>` ise `root:root 0755` kalır: ana ajanın yeni çalışma dizini `main/` ilk turunda boştur ve önceki yapıtlar `tasks/<id>/` altında kalarak yalnızca Bash üzerinden erişilir. `keys/` (`jwt.key`, `secret.key`), yapılandırma dosyası ve MITM CA anahtarı yalnızca root içindir ve sunucunun ortam bloğu artık `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`, LLM API anahtarlarını veya LLM proxy ve temel URL'lerini (Linux) taşımaz. Ajanın dosya araçları (Read, Write, Edit, MultiEdit, LS, Glob, Grep) sunucu içinde çalışır ancak yalnızca çalışmanın kendi çalışma dizinine, bir worker için ayrıca görevin `shared` dizinine ve yalnızca Read, LS ile Grep için çalışmanın kendi görev veya sohbet oturumunun taşma (spill) dizinine ulaşır: yollar `os.Root` üzerinden açılır, bu nedenle başka yerdeki mutlak yollar, `..` ve dışarı çıkan sembolik bağlantılar reddedilir ve herhangi bir sembolik bağlantı üzerinden ulaşılan çalışma dizini reddedilir. Yürütücü bir çalışma dizinini veya üst dizinlerinden birini değiştiremez; bu nedenle geriye kalan yarış durumu, `EvalSymlinks` kontrolü ile bir çalışma dizini içindeki dosyanın açılması arasındaki değişimdir ve yürütücü bunu yalnızca bir yaprak içinde yapabilir. `ingest_bbot` dosyasını aynı kısıtlama üzerinden okur. Özel araç betikleri yalnızca yürütücü ayrıcalık düşürmesi etkinken korunur: o zaman yürütücünün okuyabileceği ancak değiştiremeyeceği root sahipliğindeki `<data>/exec-scripts` dizinine yazılır; düşürme devre dışıyken çalışma dizini altındaki `.tools/` dizinine gitmeye devam eder. Komut çıktısı taşmaları (boyut sınırını aşan bir araç çağrısının tam çıktısı, sunucu içinde Norma tarafından yazılır) aynı kuralı izler: düşürme etkinken çalışma dizini dışında görev veya sohbet oturumu başına root sahipliğindeki `<data>/spill/tasks/<id>` veya `<data>/spill/sessions/<id>` dizinine gider (`root:root 0755` üst dizinler altında yürütücü grubuyla root, 0750), görevle birlikte silinir ve arşivlenir ya da konuşmayla birlikte silinir. Yürütücü orada girdi oluşturamaz, yeniden adlandıramaz veya kaldıramaz. Norma bir taşma dosyasını 0600 olarak yazar ve araç çağrısı döndüğünde sunucu onu yürütücü grubuyla root, 0640 yapar: ajan onu Read, LS veya Grep ile mutlak yolundan ya da kabuğunun veri dizinini gördüğü yerde Bash ile okur. Dosya araçları görevi veya oturumu yoldan değil çalışmadan alır, bu nedenle başka bir görevin veya oturumun taşması reddedilir ve Write, Edit, MultiEdit ile Glob orada reddedilir. Bir görevin tüm ajanları taşma dizinini paylaşır. Düşürme devre dışıyken taşmalar çalışma dizini altındaki `cmd-output/` dizinine gitmeye devam eder. Burada kapatılmamış kalan noktalar: yola göre diğer root okuma ve yazmaları açık kalır ve yürütücünün yerleştirdiği bir sembolik bağlantı bunları yönlendirebilir; böylece root çalışma alanı dışından okuyabilir veya yazabilir. Bunlar `ingest_scan_output` (yola göre root okuma), `tasks/<id>/main/uploads/` veya `sessions/<id>/uploads/` dizinleri altındaki sohbet yüklemeleri, görev arşivi paketleme (`lstat` ardından yola göre açma) ve Norma'nın sunucu içinde `os.TempDir()/norma` (`<tmp>/norma/<session>/tasks/`) altında yazdığı arka plan görevi çıktısıdır. Düşürme etkinken sunucu bu dizini başlangıçta, herhangi bir ajan süreci çalışmadan önce `root:root 0755` olarak oluşturur ve sembolik bağlantıysa veya dizin değilse ya da önceden var olan `<tmp>/norma` yürütücünün yazabileceği bir dizinse başlamayı reddeder (`TMPDIR` değerini yürütücünün yazamayacağı bir dizine ayarlayın; ARTEX dizini asla değiştirmez veya silmez). `ask_operator` görsel hazırlama (staging) bunlardan daha dardır: `tasks/<id>/uploads` dizinini `Mkdir` ile oluşturur ve `Lstat` ile kontrol eder (sembolik bağlantı veya dizin olmayan herhangi bir şey reddedilir), kopyaya `O_EXCL` ve `0640` moduyla oluşturulan rastgele `ask-operator-<unixnano>-<8 hex>.<ext>` adını verir ve kaynağı yalnızca yolun `Lstat` sonucu ile açılan dosyanın `Stat` sonucu uyuştuğunda (`os.SameFile`) açar. Kalan riskler: kontrol ile açma arasında çalışma dizini içindeki bir dizin bileşeni sembolik bağlantıyla değiştirilebilir; başlangıçtan önce veya arşiv geri yüklemeden kalan mevcut bir `uploads/` dizini yürütücü grubuyla paylaşılıp grup-yazılabilir kalabilir (böylece hazırlanan görsel sonradan değiştirilebilir); `fs.protected_hardlinks=0` durumunda yürütücünün okuyamadığı bir dosyaya sabit bağlantı (hard link) kopyalanabilir; ve `Lstat` sonrasında araya konan bir FIFO çağrıyı engelleyebilir. Docker imajında setuid programı yoktur ve `docker-compose.yml` `no-new-privileges` ayarlar. Bunlar bir sandbox değil bir kapsama katmanıdır: bir yürütücü veri dizini altındaki herkesçe okunabilir dosyaları okuyabilir, ağ izin veriyorsa loopback API'ye ve veritabanına ulaşabilir ve platform üzerinden kendisine verilen herhangi bir kimlik bilgisini kullanabilir. Kalıcılık araçları (özel araçlar, MCP sunucuları, beceriler) varsayılan olarak operatör onayı gerektirir.

## Ne Beklemelisiniz

Bu, en iyi çaba esasına göre sürdürülen açık kaynaklı bir projedir. Bir bildirimi yaklaşık bir hafta içinde onaylamayı ve sizi bilgilendirmeyi hedefliyoruz, ancak belirli yanıt veya düzeltme süreleri garanti edemeyiz.

## Bir Bildirim Kabul Edilirse

- Koordinasyon için özel bir **GitHub Security Advisory** açacağız.
- Yayımlandığında düzeltmeyi içeren sürümü belirteceğiz.
- Güvenlik açığı nitelikliyse bir **CVE** talep edebiliriz.
- İsterseniz danışma bildiriminde size veya kuruluşunuza atıfta bulunuruz.
- Varsayılan açıklama süresi: düzeltme hazır olduktan **90 gün** sonra veya karşılıklı anlaşmayla daha erken. Güvenlik açığı aktif olarak istismar ediliyorsa daha erken açıklayabiliriz.

## Bir Bildirim Reddedilirse

Nedenini açıklayacağız, örneğin:
- Bir güvenlik açığı değil, amaçlanan davranıştır.
- ARTEX'in kapsamı dışındadır (ör. bir LLM sağlayıcısı, PostgreSQL, Docker veya tarayıcıdaki bir sorun).
- Yeniden oluşturmak için yeterli bilgi yoktur.
- Bildirim, ARTEX'te belirli bir teknik kusur belirtmeden yalnızca "aracın kötüye kullanılabileceğini" ifade etmektedir.

Uygun olduğunda bildirimi herkese açık bir sıkılaştırma (hardening) issue'suna veya özellik isteğine dönüştürebiliriz.

## Kapsam Dışı

Aşağıdakiler genellikle ARTEX güvenlik açığı **sayılmaz**:
- Sahibi olmadığınız veya test etme yetkinizin bulunmadığı sistemlere yönelik saldırılar veya taramalar.
- Gerçek etkisi olmayan Self-XSS, spam veya kaba kuvvet (brute-force) denemeleri.
- Büyük ölçekli DoS/DDoS veya kaynak tüketimi saldırıları.
- Bakımcıları veya kullanıcıları hedef alan sosyal mühendislik.
- Yalnızca üçüncü taraf bağımlılıklarda bulunan ve ARTEX'i etkilemeyen sorunlar.
- Kullanıcının geçerli yetkisi varken "ARTEX'in sistemlere saldırmak için kullanılabileceğine" dair bildirimler — bu bir sızma testi aracının doğasıdır, güvenlik açığı değildir.
- Somut bir güvenlik etkisi olmayan eksik başlıklar veya sıkılaştırma yapılandırmaları.

## Güvenli Liman (Safe Harbor)

Etik güvenlik araştırmalarını memnuniyetle karşılıyoruz. Bu politikayı izler ve yalnızca yetkili kapsam içinde test yaparsanız, iyi niyetli araştırmalar için size karşı yasal işlem başlatmayız. Bu, yargı bölgenizdeki yürürlükteki yasalardan muafiyet sağlamaz.

## Açıklama Politikası

- Bir düzeltme hazır olmadan veya koordineli açıklama süresi dolmadan güvenlik açığı ayrıntılarını herkese açık paylaşmayın.
- Bakımcı onayı olmadan herkese açık PoC yayımlamayın.
- Makul bir süre içinde yanıt alamazsanız açıklamadan önce lütfen yukarıdaki iletişim kanalı üzerinden hatırlatma yapın.

ARTEX'i daha güvenli hale getirmeye yardımcı olduğunuz için teşekkür ederiz.

## Anahtar döndürme ve fail-closed başlangıç

- **Fail-closed başlangıç**: ARTEX başlangıçta anahtar dizinini `0700` olarak sıkılaştırır (imajın `0700` iznini maskeleyen host bind mount'larına karşı), `IsolationSelfTest` içinde `keys/`, `jwt.key`, `secret.key` ve `config.json` dosyalarının yürütücü UID tarafından okunamadığını doğrular ve `ARTEX_ALLOW_UNISOLATED=1` açıkça ayarlanmadıkça izolasyon kontrolleri başarısız olursa başlamayı reddeder.
- **Sır döndürme**: `jwt.key` ve `secret.key` anahtarlarını atomik olarak döndürmek, durağan tüm veritabanı sırlarını tek bir işlemde yeniden şifrelemek ve tüm etkin JWT oturumlarını geçersiz kılmak için `scripts/rotate-secrets.sh` betiğini kullanın (bkz. `docs/OPS.md`).
