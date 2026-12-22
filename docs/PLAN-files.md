# Plan: faylın içini FTK Imager olmadan açmaq

## Vəziyyət

FTK Imager lazım deyil. `core/src/ad1.rs` AD1-i özü oxuyur, tool-lar üçün faylları elə oradan çıxarırıq və MD5-i image-dəki ilə tutuşdururuq. Çatışmayan yalnız interfeysdir: istənilən faylı seçib açmaq.

Heç bir mərhələ konkret lab-a bağlı deyil.

## Edilib

A, B, C, D və E mərhələləri hazırdır. Plandan fərqli olan yerlər:

- Faylı tanımaq üçün image daxilindəki nömrə əvəzinə evidence yolu işlənir: ad təkrarlananda məlumatı olan ilk element götürülür.
- PDF, DOCX və XLSX-in içi indekslənmir.
- Outlook 2013+ `OST` oxunmur (`PST` oxunur).
- Silinmiş və artıq heç bir qovluqda görünməyən məktublar və Skype mesajları bərpa edilmir.

## Təhlükəsizlik qaydaları

- Sübut faylları etibarsız sayılır. App onları heç vaxt işə salmır və Windows-un defolt proqramı ilə açmır.
- Mətn yalnız düz mətn kimi göstərilir (HTML və script icra olunmur).
- `Save a copy` yalnız case qovluğuna yazır. Antivirus hack tool nüsxəsini tuta bilər, exclusion istifadəçinin qərarıdır.
- Böyük fayllar hissə-hissə oxunur.

## A. Fayla baxış və çıxarma

Ən çox işə yarayan mərhələ, birinci edilir.

| İş | Harada |
|---|---|
| `files` cədvəlinə image daxilindəki nömrə (eyni adlı elementlər qarışmasın) | `case.rs`, `engine.rs` |
| Faylı hissə ilə oxumaq, nüsxə çıxarmaq, MD5 yoxlamaq | `evidence.rs`, `main.rs` |
| Baxış paneli: `Text` (UTF-8 / UTF-16), `Hex`, `Image` (ölçüləri ilə), `SQLite` (cədvəllər, yalnız oxumaq) | yeni `FileView.tsx` |
| Files tabında sətrə klik → baxış; digər cədvəllərdən `Open file` | `DataView.tsx`, `Detail.tsx` |
| `FileSlack`, `$I30` və qısa adlı təkrarları gizlədən açar | Files tabı |

- Yeni asılılıq: `rusqlite` (bundled).
- CSP-yə şəkillər üçün `img-src 'self' data:` əlavə olunur.
- Köhnə case-lərdə bir dəfə yenidən `Scan` lazım olacaq.

**Hazır sayılır:** çıxarılan nüsxənin MD5-i image-dəki ilə eynidir; mətn, şəkil və SQLite faylı app-in içində açılır.

## B. Fayl məzmununda axtarış

- İstifadəçi qovluqlarındakı 5 MB-a qədər mətn fayllarını indeksləmək (`content` cədvəli).
- `Search` və `Trace` fayl adı ilə yanaşı içindəki sözü də tapır.
- Ölçü və format səbəbindən buraxılan faylların sayı göstərilir, "tapılmadı" ilə "baxılmadı" qarışmasın.

**Hazır sayılır:** yalnız faylın içində olan söz `Search`-də çıxır.

## C. Skype (`main.db`)

- Hesablar, kontaktlar, mesajlar və fayl göndərişləri ayrıca cədvəllər kimi.
- Mesajlar timeline-a düşür, `User` sütunu doldurulur.
- SQLECmd-də Skype map-i yoxdur, ona görə `rusqlite` ilə birbaşa oxunur.
- Yalnız klassik Skype bazası. Yeni Skype və Teams bura daxil deyil.

## D. Outlook (`PST` / `OST`)

- Məktublar (kimdən, kimə, mövzu, vaxt, mətn) və qoşmalar (ad, ölçü, `Save a copy`).
- Namizəd kitabxana: `outlook-pst` (MIT, repo `microsoft/outlook-pst-rs`). İstifadədən əvvəl lisenziyanı repo-da təsdiqləyib real faylda sınamalıyam.
- İşləməsə: `Save a copy` ilə faylı kənar proqramda açmaq qalır.

Ən böyük və ən riskli mərhələdir.

## E. Kiçik boşluqlar

- Overview → USB kartına `USBSTOR` (serial nömrələr).
- Overview → System: OS versiyası və DHCP lease vaxtı.
- Recycle Bin-də `$I` olmayan `$R` fayllarını da göstərmək.

## Sonraya

- Internet Explorer tarixçəsi (`WebCacheV01.dat`, ESE formatı).
- `E01` disk image dəstəyi.

## Ardıcıllıq və yoxlama

A → E → B → C → D. Hər mərhələ ayrıca commit olunur və işlək vəziyyətdə qalır.

- Hər mərhələyə unit test.
- İki mövcud image-də yoxlama. Lab cavabları hesabatlara yazılmır.
- Eyni evidence iki dəfə parse ediləndə saylar eyni çıxmalıdır.
- App yenidən yığılanda bağlanıb açılmalıdır, ona görə vaxtı sizinlə razılaşdırılır.
