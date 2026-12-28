# Katkıda Bulunma

[English](CONTRIBUTING.md) · [Deutsch](CONTRIBUTING.de.md) · [日本語](CONTRIBUTING.ja.md) · [Русский](CONTRIBUTING.ru.md) · **Türkçe**

## İlk katkı

- **Geri bildirim paylaşın.** Aynı sorun veya öneri için [açık issue'ları](https://github.com/BaaRai/ARTEX/issues) kontrol edin ve yeni ayrıntıları oraya ekleyin. Yeni bir fikir için ne yapmaya çalıştığınızı ve bunu neyin kolaylaştıracağını açıklayın.
- **Sorun bildirin.** Kısa bir yeniden oluşturma adımı ve ilgili ortam bilgisini ekleyin. Arayüz (UI) sorunları için hassas verilerden arındırılmış bir ekran görüntüsü ve tarayıcı sürümü yardımcı olur. Paylaşmadan önce kimlik bilgilerini, özel URL'leri ve hassas görev verilerini temizleyin.
- **Güvenlik sorunu bildirin.** Güvenlik açığı için herkese açık issue açmayın; özel bildirim için [SECURITY.tr.md](SECURITY.tr.md) (veya [SECURITY.md](SECURITY.md)) yönergelerini izleyin.
- **Küçük bir değişiklik gönderin.** Dokümantasyon düzeltmesi veya odaklanmış bir UI iyileştirmesi başlamak için iyi bir yerdir. Çakışan çalışmalar için [açık pull request'leri](https://github.com/BaaRai/ARTEX/pulls) kontrol edin ve okuyucuların tartışmayı bulabilmesi için PR'ınızda ilgili issue'ya atıfta bulunun.

## Pull request'ler

- **Katkıda bulunan başına en fazla 7 açık pull request.** Depo, taslaklar dahil GitHub'ın pull request oluşturma sınırını uygular: bu sınıra ulaştığınızda yenisini açmadan önce birini kapatın veya birleştirin (merge). İnceleme manuel olarak, tek seferde bir değişiklik şeklinde yapılır; daha büyük bir yığın hem herkesi hem de sizi yavaşlatır. Sırada daha fazla değişikliğiniz varsa bunları listeleyen tek bir issue açın ve mevcutların incelenmesini bekleyin.
- **PR başına tek bir odaklanmış değişiklik.** Bir değişikliğin birbirinden bağımsız parçaları varsa bunları az sayıda PR'a bölün ve her açıklamada diğer parçaların neye bağlı olduğunu belirtin.
- **Her PR'ı incelenebilir tutun.** Bağımsız parçaları bölün ve her açıklamada diğer parçaların neye bağlı olduğunu belirtin. Keyfi bir satır sayısı yerine PR başına tutarlı tek bir değişiklik hedefleyin. Büyük mekanik değişiklikler (yerelleştirme dosyaları, dokümantasyon, üretilmiş kod, test fikstürleri) bir anahtar-eşlik (key-parity) kontrolü, şema kontrolü veya test ile doğrulandığında uygundur; nasıl doğruladığınızı belirtin. Bir PR güvenilir şekilde incelenemeyecek veya denetlenemeyecek kadar büyükse `feature` etiketiyle beklemeye alınır ve alt sisteme göre bölmeniz istenir. İnceleme birimi özelliğin kendisi değil, PR'dır.
- **Güvenlik, eşzamanlılık ve veritabanı değişiklikleri küçük kalmalıdır.** Bunlar satır satır incelenir ve birleştirme öncesinde otomatik denetimden geçer; erken bölün ve riskli kısmı izole tutun.
- **Her PR ilk yanıtı alır.** Beklemeye alınan bir PR açık kalır; bölme talebini karşılayıp tekrar inceleme isteyin. Yinelenen veya geçersiz kılınan PR'lar, nedeni ve yerini alan PR numarası belirtilerek kapatılır.
- **Çakışan çalışmalarda ilk gelen önceliklidir.** İki veya daha fazla PR aynı issue'yu veya aynı düzeltmeyi ele alıyorsa en erken açılan ilk şansı alır. İnceleme bulgularını o PR'a yazın ve yazarına düzeltmesi için zaman tanıyın. Daha sonraki bir kopyayı yalnızca önceki PR terk edilmişse veya düzeltilemiyorsa birleştirin ya da bakımcı (maintainer) tarafında yenisini açın. Yerine yenisini koyduğunuzda kapatma yorumunda bunu belirtin ve ilk yazara atıfta bulunun.
- **Değişikliği açıklayın.** Sorunu, davranış değişikliğini ve neyi test ettiğinizi belirtin. Açıklaması olmayan bir pull request değişiklik talebi olarak değerlendirilir.
- **"Allow edits by maintainers" seçeneğini açık bırakın.** Kişisel fork'lardan açılan pull request'lerde bakımcı düzenleme onay kutusunu işaretli bırakın; böylece bakımcılar küçük çakışmaları çözebilir veya ek gidip gelme olmadan dalınızda küçük düzeltmeler yapabilir.
- **`CHANGELOG.md` dosyasını düzenlemeyin.** Bakımcılar sürüm zamanında değişiklik günlüğünü günceller; `main` hızlı ilerlerken `CHANGELOG.md` dosyasına dokunmamak gereksiz birleştirme çakışmalarını önler.
- **Sağlayıcı desteği genel kalır.** OpenAI veya Anthropic uyumlu herhangi bir uç nokta bir model profili üzerinden çalışır; sağlayıcı kolaylıkları satıcı logoları, promosyon kodları, gömülü satıcı uç noktaları veya satıcıya özel ortam değişkenleri olmadan tarafsız bir ön ayar (ad ve temel URL) veya doküman tarifi olarak eklenir. Yeni bir iletişim biçimi (wire format) şema göçü (migration), profil kaydetme/yükleme testi ve canlı bağlantı testi gerektirir.

## Web uygulamasını kontrol etme

Node 22 kullanın ve depo kökünden `bash scripts/verify.sh --web-only --keep-going` komutunu çalıştırın. Bu komut TypeScript'i kontrol eder ve `web/package.json` içindeki tüm `test:*` betiklerini çalıştırır. Hata özeti, başarısız olan her kontrolü yeniden çalıştırmak için gereken komutu verir. İlk hatada durmak için `--keep-going` bayrağını kaldırın.

Biome ve statik derleme için `--full` ekleyin. Biome için LF satır sonlarına sahip bir checkout ve statik derleme için POSIX kabuğu kullanın. Temiz bir CI kurulumunu yeniden üretmek için önce `(cd web && npm ci)` çalıştırın. Doğrulayıcı, kilit dosyası (lockfile) daha yeni olmadığı sürece mevcut `web/node_modules` dizinini yeniden kullanır.

Her yeni `test:*` betiği için `.github/workflows/ci.yml` içindeki `web` işine eşleşen bir `npm run test:…` adımı ekleyin. Bağımlılıkları kurmadan yerel ve CI komutlarının uyuştuğunu kontrol etmek için `bash scripts/test-verify.sh` çalıştırın.

## Go bağımlılıklarını kontrol etme

Ana CI işi ve sürüm derlemeleri `go.mod` içindeki Go sürümünü kullanır. Derlemeden önce CI ve `scripts/verify.sh --go-only`, güncel olmayan modül dosyalarını bildirmek için `go mod tidy -diff` ve indirilen modül önbelleğinde değişiklik olup olmadığını kontrol etmek için `go mod verify` çalıştırır. İlk kontrol bir fark gösterirse projenin Go sürümüyle `go mod tidy` çalıştırın ve `go.mod` ile `go.sum` değişikliklerini birlikte gözden geçirin. Mevcut bir Windows checkout'unda `go.sum` dosyasının her satırı değişmiş görünüyorsa LF satır sonlarıyla kaydedip kontrolü tekrarlayın.

## Docker imaj sabitlemelerini (pin) güncelleme

`Dockerfile` ve `docker-compose.yml` içindeki PostgreSQL servisi okunabilir bir etiket ve ardından bir özet (digest) kullanır. Üst akış güvenlik güncellemeleri için bu sabitlemeleri düzenli olarak gözden geçirin. Bir sabitlemeyi yenilerken `docker buildx imagetools inspect <image>:<tag>` çalıştırın ve en üst düzey indeks özetini kullanın. Güncellemeyi önermeden önce indeksin `linux/amd64` ve `linux/arm64` içerdiğini doğrulayın. İnceleyenlerin değişikliği doğrulayabilmesi için eski ve yeni özetleri PR'a kaydedin.

## Issue'lar

- Issue başına tek sorun. Sürümü veya commit'i, ne çalıştırdığınızı ve ne beklediğinizi ekleyin.

## Güvenlik

- ARTEX'in kendisindeki bir güvenlik açığı için herkese açık issue açmayın. [Özel bildirim yönergelerini](SECURITY.tr.md#güvenlik-açığı-bildirme) izleyin.
