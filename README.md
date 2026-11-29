# Mağaza Paneli

Pazaryeri satışlarının kâr-zarar paneli. Sayfa GitHub Pages'te, veriler Supabase'de (`magaza-panel` projesi, Frankfurt). Trendyol verisi saatte bir kendiliğinden çekilir.

- `index.html` sayfanın kendisi (tek dosya, Windows 11 görünümü)
- `manifest.webmanifest`, `sw.js`, `icon-*.png` telefona/masaüstüne uygulama olarak eklemek için
- `supabase/migrations/` veritabanı kurulumu (tablolar, kilitli fonksiyonlar, zamanlama)
- `supabase/functions/trendyol-sync/` Trendyol'dan veri çeken sunucu fonksiyonu

## Güvenlik

- **Bu depoda gizli bilgi yoktur.** Sayfadaki Supabase anahtarı herkese açık (publishable) anahtardır; tek başına hiçbir veriye erişemez.
- Tüm tablolar kilitli (RLS açık, politika yok). Sayfa yalnızca `app_*` fonksiyonlarını çağırabilir ve bunlar giriş sonrası verilen oturum anahtarını ister.
- Giriş: şifre (bcrypt ile saklanır). Aynı IP'den 15 dakikada 5, toplamda 20 hatalı denemeden sonra giriş geçici olarak kilitlenir. Oturum 30 gün geçerlidir; şifre değişince tüm cihazlarda kapanır.
- Pazaryeri API anahtarları panelden girilir ve Supabase Vault'ta şifreli saklanır. Panel dahil hiçbir yer bunları geri göstermez; yalnızca sunucudaki veri çekme fonksiyonu okur.
- **API anahtarlarını asla bu depoya, bir koda ya da sohbete yazmayın.** Yalnızca paneldeki Pazaryerleri formuna yapıştırın.

## Kurulum (bir kez)

1. Supabase'de `supabase/migrations/20261129_kurulum.sql` çalıştırılır ve `trendyol-sync` fonksiyonu yüklenir (yapıldı).
2. GitHub'da Settings → Pages → Branch: `main`, klasör `/ (root)` → Save.
3. Panel ilk açılışta size verilen tek kullanımlık **kurulum kodunu** ve yeni şifrenizi ister.
4. Pazaryerleri → Trendyol → Satıcı ID, API Key, API Secret yapıştırılır → "Kaydet ve test et". Başarılıysa son 12 ay arka planda yüklenir (~15 dk).

## Güncelleme

`index.html` değiştirilip `main` dalına gönderilir; Pages 1-2 dakikada yeniler. Uygulama olarak eklenmiş cihazlar bir sonraki açılışta yeni sürümü alır.

`.github/workflows/keepalive.yml` haftada iki kez küçük bir istek atarak ücretsiz Supabase projesinin duraklatılmasını önler.

## Sürüm yayınlama
Her güncellemede iki yeri aynı numaraya getirin: `index.html` içindeki `APP_VERSION` ve `version.json` (`version`, `date`, `notes`). Panel sağ üstteki sürüm düğmesiyle `version.json`'u denetler; yayındaki sürüm daha yeniyse "Güncelle ve yükle" önbelleği temizleyip yeni sürümü açar.
