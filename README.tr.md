<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX

**Kanıtlarını saklayan otonom sızma testi platformu.**

[English](README.md) · [Bahasa Indonesia](README.id.md) · **Türkçe**

Kendi sunucunuzda barındırılan çoklu ajan (multi-agent) saldırı güvenliği. Bir planlayıcı keşif yapar, worker'lar gerçek araçları çalıştırır ve her bulgu onu kanıtlayan varlıklara ve HTTP trafiğine bağlı kalır.

[![Release](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![Downloads](https://img.shields.io/github/downloads/BaaRai/ARTEX/total?color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](LICENSE)
[![X](web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Hızlı başlangıç](#hızlı-başlangıç) · [Kurulum rehberi](INSTALL.tr.md) · [Nasıl çalışır](#nasıl-çalışır) · [Kurulum](#kurulum) · [Katkıda bulunma](CONTRIBUTING.tr.md) · [Güvenlik](SECURITY.tr.md)

</div>

---

ARTEX, kendi sunucunuzda barındırılan, LLM güdümlü bir sızma testi platformudur. Bir tarayıcı etrafında dönen basit bir sohbet sarmalayıcısı değildir: bir planlayıcı hedefi niyetlere (intent) böler, worker'lar bunları gerçek araçlarla yürütür ve sonuçlar **iki bağlantılı grafiğe** geri yazılır: biri hedef hakkında bildikleriniz için, diğeri testin nasıl ilerlediği için. Her bulgu onu doğrulayan yakalanmış istek ve yanıtı taşıyabilir ve her otonom eylem kapsam kuralları, onay kapıları ve bütçelerden geçer.

- **Sohbet etmez, keşfeder.** Hedef ayrıştırma, niyet dağıtımı, worker yürütmesi ve geri yazım, hedef kanıtlanana kadar ilerleyen kapalı bir döngü oluşturur.
- **İki grafik, tek denetim izi.** Paylaşılan varlık grafiği *neyin var olduğunu*; görev başına keşif grafiği *neyin denendiğini, ne ürettiğini ve nedenini* söyler. Çapalar (anchor) ikisini birbirine bağlar.
- **Kanıtlı bulgular.** Kayıt yapan MITM proxy ve tarayıcı eklentisi gerçek trafiği yakalar; bulgular, kanıt alıntıları ve yeniden testler tam olarak ilgili istek/yanıta bağlanır.

## Hızlı başlangıç

Önerilen yol Docker Compose'dur (`ARTEX` + `PostgreSQL 16`):

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

1. **1) all-Docker** seçeneğini seçin.
2. <http://localhost:8787> adresini açın.
3. İlk açılışta başlangıç günlüğündeki kurulum token'ını girin:

```bash
docker compose logs artex | grep "Setup token"
# veya tek başına Compose v2 için:
docker-compose logs artex | grep "Setup token"
```

Ayrıntılı kurulum, Windows/macOS Docker Desktop katmanı, SELinux ve sorun giderme adımları için [Kurulum Rehberi (INSTALL.tr.md)](INSTALL.tr.md) dosyasına bakın.

## Nasıl çalışır

1. **Kapsam ve hedef tanımı:** Görev için kapsam kuralları, izin listeleri ve bütçe sınırları belirlenir.
2. **Planlayıcı ve Worker'lar:** Planlayıcı hedefi alt niyetlere böler; izole edilmiş worker'lar gerçek güvenlik araçlarını çalıştırır.
3. **Trafik ve kanıt yakalama:** MITM proxy ve tarayıcı eklentisi HTTP/HTTPS trafiğini kaydeder ve bulguları doğrudan ilgili isteklere/yanıtlara bağlar.
4. **Raporlama ve yeniden test:** Doğrulanmış bulgular CVSS puanları, kanıt alıntıları ve yeniden test desteğiyle sunulur.

## Kurulum

- **Tek tıkla betik:** `./install.sh`
- **Manuel Docker Compose:** Ayrıntılar için [INSTALL.tr.md](INSTALL.tr.md)
- **Kubernetes (Helm):** [`deploy/helm/artex`](deploy/helm/artex/README.md)

## Katkıda bulunma ve Güvenlik

- Katkı kuralları ve PR yönergeleri için [CONTRIBUTING.tr.md](CONTRIBUTING.tr.md) dosyasına bakın.
- Güvenlik açığı bildirimleri ve izolasyon mimarisi için [SECURITY.tr.md](SECURITY.tr.md) dosyasına bakın.
