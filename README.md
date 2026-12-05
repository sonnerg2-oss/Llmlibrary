# Kütüphane Sidecar v1 — Localhost + Barkod + Telefon Kamerası (JPG)

Mevcut herhangi bir kütüphane yazılımına (Koha, Yordam, web panelleri, masaüstü yazılımları) bağlanabilen, **sıfır dış Python bağımlılıklı**, `localhost` tabanlı hibrit zeka ve kataloglama motoru.

## Mimari Akış

1. **Ön Kilit (0 ms):** Barkod / ISBN-13 / ISBN-10 kontrol basamağı doğrulaması (`engine/isbn_utils.py`).
2. **Telefon Kamerası & JPG Kapak Deposu:**
   - Telefon tarayıcısından çekilen fotoğraflar istemcide doğrudan **JPG (`image/jpeg`)** formatına dönüştürülür, sunucuda JPEG imzası (`FF D8 FF`) doğrulanıp `data/covers/<isbn>.jpg` olarak saklanır.
   - Barkod tek başına okutulduğunda OpenLibrary / Google Books API üzerinden gerçek kitap künyesi ve kapak görseli `.jpg` olarak indirilir.
3. **Yerel LLM (`gemma3:4b` — Ollama):**
   - Kitap kapağı JPG görselinden Vision OCR ile başlık/yazar/ISBN okuma.
   - Dinamik `config/library_config.json` kurallarına göre Dewey sınıfı, kategori, özet ve etiket üretimi.
4. **Son Doğrulama Kapısı (0 ms):** Uydurma ISBN ve config dışı Dewey/kategori engelleme, eksik sinyal küme farkı ve SQLite (`data/library.db`) kaydı.

## Kurulum ve İlk Testler (Windows PowerShell / Linux)

Harici `pip install` gerektirmez; Python 3.9+ yeterlidir.

### 1. Deterministik Birim ve Canlı HTTP Testleri
```powershell
python -m unittest discover -s tests -v
```

### 2. Localhost + Telefon Kamera Sunucusunu Başlat
```powershell
python run_server.py
```

Sunucu açıldığında terminalde iki adres görünür:
- **Bilgisayar:** `http://127.0.0.1:8090/mobile`
- **Telefon (Aynı Wi-Fi):** `http://<PC_LAN_IP>:8090/mobile`

### 3. Telefondan Kamera Bağlantısı
- Telefonunuzu bilgisayarla **aynı Wi-Fi ağına** bağlayın ve terminalde yazan `http://<PC_LAN_IP>:8090/mobile` adresini telefon tarayıcısında açın.
- **HTTP bağlantıda (SSL'siz):** Turuncu **"Telefon Kamerası (JPG)"** butonuna dokunun. Telefonun kendi arka kamerası açılır, fotoğrafı çektikten sonra görsel otomatik JPG'ye çevrilip sunucuya aktarılır ve `data/covers/<isbn>.jpg` olarak kaydedilir.
- **Windows Güvenlik Duvarı Notu:** Telefon bağlanamazsa PowerShell (Yönetici) üzerinden 8090 portuna yerel ağ izni verin:
  ```powershell
  New-NetFirewallRule -DisplayName "Library Sidecar 8090" -Direction Inbound -Protocol TCP -LocalPort 8090 -Action Allow
  ```
- **Canlı Video Akışı (HTTPS) İsterseniz:** `run_server.py --ssl-cert cert.pem --ssl-key key.pem` ile başlatabilirsiniz.

## GitHub Actions CI / Ollama Test Hattı

Proje, `.github/workflows/llm-library-ci.yml` iş akışını içerir. GitHub'a `push` veya `pull_request` yapıldığında:
1. Saniyeler içinde **0 ms deterministik testleri** çalıştırır.
2. `actions/cache@v4` ile `gemma3:4b` modelini önbelleğe alıp GitHub Actions `ubuntu-latest` sunucularında ücretsiz olarak Ollama servis eder.
3. Canlı Ollama modeliyle entegrasyon testlerini koşar.

## REST API Uç Noktaları (Harici Program Entegrasyonu)

| Yöntem | Uç Nokta | Açıklama |
| :--- | :--- | :--- |
| `GET` | `/health` | Sunucu, Ollama durumu ve telefon LAN adresi |
| `GET` | `/mobile` | Telefon kamera & barkod tarayıcı arayüzü |
| `POST` | `/api/v1/validate-barcode` | 0 ms ISBN-13 / ISBN-10 kontrol doğrulaması |
| `POST` | `/api/v1/ingest` | Barkod + isteğe bağlı JPG kapak + online künye + LLM kataloglama |
| `POST` | `/api/v1/books/<isbn>/cover` | Mevcut kitaba telefon kamerasından JPG kapak ekleme/güncelleme |
| `GET` | `/api/v1/books?q=...` | Kayıtlı kitapları ve JPG kapak yollarını JSON olarak listeleme |
| `GET` | `/api/v1/export/csv` | Tüm kataloğu Excel uyumlu (UTF-8 BOM, noktalı virgül ayrıştırıcılı) CSV olarak indirme |
| `GET` | `/covers/<isbn>.jpg` | Kayıtlı kitap kapak görselini `image/jpeg` olarak sunma |
