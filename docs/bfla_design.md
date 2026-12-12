# BFLA (Broken Function Level Authorization) Tespit Modülü Tasarım Dokümanı

**Proje:** IDOR_Scanner — Bağlam-Farkında API Zafiyet Tarayıcısı
**Kapsam:** OWASP API5:2023 (Broken Function Level Authorization / Dikey Yetki Yükseltme)
**Aşama:** 6. Hafta Mimari Tasarım (7. Hafta Implementasyon Temeli)

---

## 1. Amaç ve BOLA ile Mimari Fark

BOLA (API1:2023) aynı yetki seviyesindeki iki kullanıcının birbirinin nesnelerine erişimini test ederken, BFLA (API5:2023) düşük yetkili veya kimliksiz bir aktörün yüksek yetkili fonksiyonları (`/admin/*`, `/_debug`, `DELETE`/`PUT` işlemleri) çalıştırabilmesini test eder.

| Bileşen | Yatay BOLA Motoru (Mevcut) | Dikey BFLA Motoru (Yeni Tasarım) |
| :--- | :--- | :--- |
| **Oturum Çifti** | Aynı rolde iki kullanıcı (`userA` vs `userB`) | Farklı yetki seviyeleri (`admin` > `user` > `anonymous`) |
| **Saldırı Yüzeyi** | Path / Query nesne ID parametreleri | Fonksiyon yolu (`/admin/`, `/_debug`) ve HTTP metodu |
| **Doğrulama Sinyali** | Yanıttaki hassas verinin kurbana ait olması | Düşük yetkili rolün yetkili aksiyona ulaşması / yürütmesi |

---

## 2. Gerçek Hedef Gözlemleri (Ground Truth — VAmPI & OWASP crAPI)

Tasarım kararları aşağıdaki canlı hedef gözlemlerine dayandırılmıştır:

| Hedef | İstek | Test Rolü | HTTP Kodu | Yanıt Özeti | Tasarım Çıkarımı |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VAmPI** | `GET /users/v1/_debug` | `anonymous` | `200` | Tüm kullanıcılar (`password`, `admin`) | `anonymous` rolü zorunlu; çoklu kullanıcı verisi = `BFLA_CONFIRMED` |
| **VAmPI** | `GET /users/v1/_debug` | `user` (`userA`) | `200` | Tüm kullanıcılar (`password`, `admin`) | Yetkisiz kullanıcı debug verisine erişti = `BFLA_CONFIRMED` |
| **VAmPI** | `DELETE /users/v1/olmayan_test` | `user` (`userA`) | `401` | `"Only Admins may delete users!"` | Yetki kontrolü DB sorgusundan önce çalıştı = `LIKELY_SAFE` |
| **VAmPI** | `DELETE /users/v1/olmayan_test` | `anonymous` | `401` | `"No authorization token provided"` | Kimlik doğrulama engelledi = `LIKELY_SAFE` |
| **crAPI** | `DELETE .../user/videos/999999` | `user` (`userA`) | `404` | `"Didn't get any profile video name"` | Normal kullanıcı yolu, kayıt yok |
| **crAPI** | `DELETE .../admin/videos/999999` | `user` (`userA`) | `404` | `"Didn't get any profile video name"` | **Kritik:** `/admin/` yolu `403` yerine DB katmanına ulaştı = `NEEDS_REVIEW` |
| **crAPI** | `DELETE .../admin/videos/999999` | `anonymous` | `401` | `CRAPIResponse(message=Invalid Token)` | JSON olmayan hata gövdeleri düz metin olarak işlenmeli |

---

## 3. Desteklenecek 3 BFLA Saldırı Vektörü

1. **Privilege Downgrade (`privilege_downgrade`):** Keşfedilen yönetici/dahili uç noktaların (`/admin`, `/_debug`, `/internal`, `/manage`, `DELETE`) daha düşük yetkili (`user`) ve kimliksiz (`anonymous`) oturumlarla tekrarlanması.
2. **Path Swapping (`path_swapping`):** Normal kullanıcı yollarındaki rol segmentlerinin sistematik olarak yönetici segmentleriyle değiştirilmesi (ör. `/user/` -> `/admin/`, `/users/` -> `/admins/`).
3. **Method Tampering (`method_tampering`):** Yalnızca `GET` izni verilen uç noktalara `DELETE`, `PUT`, `PATCH` istekleri gönderilerek metot bazlı yetkilendirme atlaması aranması.

---

## 4. Rol Hiyerarşisi ve Konfigürasyon Şeması

`config/users.yaml` mevcut BOLA testleriyle geriye dönük uyumlu kalacak şekilde opsiyonel `role` alanı ile genişletilecektir (belirtilmezse varsayılan: `user`):

- `anonymous` (Seviye `0`): `Authorization` başlığı olmadan gönderilen istekler.
- `user` (Seviye `1`): Standart doğrulanmış kullanıcı.
- `admin` (Seviye `2`): Yönetici referans (baseline) oturumu.

Örnek yapılandırma:

    users:
      adminUser:
        username: admin
        password: "..."
        role: admin
      userA:
        username: testA
        password: "..."
        role: user

---

## 5. Bağlam-Farkında BFLA Karar Ağacı

Yalnızca HTTP durum koduna güvenmek yerine 4 katmanlı analiz uygulanacaktır:

1. **Kesin Reddetme Katmanı:** HTTP `401`, `403`, `405` -> `LIKELY_SAFE`.
2. **Yumuşak Reddetme (Soft-Deny) Katmanı:** HTTP `200`/`204` dönse dahi yanıt gövdesinde (JSON veya düz metin) `"only admins"`, `"unauthorized"`, `"forbidden"`, `"permission denied"`, `"access denied"` ifadeleri geçiyorsa -> `LIKELY_SAFE`.
3. **Admin Yolu İş Mantığı 404 Katmanı:** Hedef uç nokta `expected_role == admin` olarak sınıflandırılmışsa ve düşük yetkili oturum `401`/`403` yerine uygulama kaynaklı `404` alıyorsa -> yetki katmanının atlandığına dair güçlü gösterge olduğu için **`NEEDS_REVIEW`** (gerçek kaynak ID'si ile doğrulama gerekir).
4. **Başarılı Erişim ve Referans Karşılaştırma Katmanı (`2xx`):**
   - `admin` referans yanıtı mevcutsa `DeepDiff` ile yapısal benzerlik karşılaştırılır; anahtar yapısı örtüşüyorsa -> **`BFLA_CONFIRMED`**.
   - `admin` oturumu yoksa; yanıtta çoklu kullanıcı kaydı, hassas alan (`password`, `email`, `admin` bayrağı) veya işlem başarı ifadesi (`deleted`, `updated`) bulunuyorsa -> **`BFLA_CONFIRMED`**, belirsiz/boş `200` gövdesi ise -> **`NEEDS_REVIEW`**.

---

## 6. Yan Etki Güvenliği (`safe_mode`)

`DELETE`, `PUT` ve `PATCH` metotları hedef veritabanında kalıcı değişiklik yapabileceğinden:
- Varsayılan olarak `safe_mode = True` çalışacaktır.
- `safe_mode` açıkken yıkıcı metotlar yalnızca yapılandırmada izin verilen test ID'leri (veya var olmayan sentinel ID'ler, ör. `999999`) üzerinde koşacaktır.

---

## 7. Planlanan Dosya Yapısı (7. Hafta Implementasyonu)

- `scanner/core/bfla_models.py` — BFLA Pydantic veri şemaları (6. haftada tanımlandı)
- `scanner/core/endpoint_classifier.py` — Admin/debug sınıflandırma ve Path Swapping aday üretici
- `scanner/core/bfla_analyzer.py` — 4 katmanlı karar motoru ve Soft-Deny filtresi
- `scanner/core/vertical_bfla.py` — Oturum tekrarlama ve `safe_mode` yürütücüsü
- `tests/test_bfla_analyzer.py` — Pozitif, negatif, soft-deny, 404-bypass ve anonymous birim testleri
