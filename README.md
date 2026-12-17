# PDF e-Sign · Semnătură Digitală PDF Pro

**Semnează un lot de planșe și documente PDF cu un singur PIN.** Alegi pagina și poziția semnăturii pentru fiecare fișier, verifici cartușele și confirmi lotul. Aplicația salvează copiile în folderul `Semnate` de lângă fiecare original.

PDF e-Sign este o aplicație desktop pentru arhitecți și proiectanți care pregătesc documentații D.T.A.C., P.Th. sau ISU. Ai nevoie de un token cu driver PKCS#11 și de un certificat RSA. Documentele sunt procesate local.

[Descarcă PDF e-Sign v1.03](https://github.com/ionutanton/pdf-e-signer/releases/tag/v1.03) · [Instalare](#instalare) · [Semnarea unui lot](#semnarea-unui-lot) · [Documente deja semnate](#documente-deja-semnate)

## Noutăți în v1.03

- **Poziționare pe planșe CAD.** Textul, sigla și conturul fac parte din același câmp PDF. Aplicația ține cont de rotația foii, decupaj, originea coordonatelor și scara paginii. Poți roti manual semnătura în pași de 90°.
- **Semnare incrementală.** Aplicația adaugă o revizie PDF și verifică integritatea semnăturilor anterioare înainte și după semnare.
- **Verificare înainte de PIN.** Vezi un detaliu al semnăturii pentru fiecare document pregătit și poți identifica fișierele blocate sau fără chenar.
- **Salvare fără suprascriere.** Aplicația verifică rezultatul într-un fișier temporar. Dacă `A01_semnat.pdf` există deja, următoarea copie primește numele `A01_semnat_2.pdf`.

![Fereastra de verificare v1.03 cu patru planșe pregătite, una fără chenar și câmpul PIN centrat](pdf-e-sign-v1.03.png)

*Exemplu cu date fictive. Pentru a include și planșa A05, apasă **Înapoi** și desenează chenarul pe acea planșă.*

## Instalare

Instalează driverul PKCS#11 furnizat pentru tokenul tău. Descarcă arhiva versiunii dorite sau clonează proiectul. Instalatorul are nevoie de acces la internet pentru descărcarea dependențelor.

> **Actualizare de la v1.02**
>
> Închide aplicația și copiază toate fișierele v1.03 în folderul ei. Păstrează `signature_settings.json` și `python_env`. Rulează din nou instalatorul pentru a instala pyHanko. Fișierele `pdf_signing.py`, `signature_layout.py` și `requirements.txt` trebuie să fie lângă `pdf-e-sign.py`.

### Windows

1. Extrage arhiva într-un folder local.
2. Rulează `install.bat`. Dacă lipsește mediul Python portabil, instalatorul îl descarcă automat.
3. Pornește aplicația cu `pdf-e-sign.bat`.

### Linux · Ubuntu sau Debian

Ai nevoie de Python 3.10 sau mai nou. Deschide terminalul în folderul proiectului și rulează comenzile de mai jos. Instalatorul folosește `sudo` pentru pachetele de sistem și creează mediul virtual `python_env`.

```bash
chmod +x install.sh pdf-e-sign.sh
./install.sh
./pdf-e-sign.sh
```

Mulțumiri lui **Dan Stoian** pentru contribuția la dezvoltarea și testarea suportului Linux.

## Semnarea unui lot

1. **Adaugă PDF-urile** prin glisare în fereastră sau cu butonul **Adaugă**.
2. **Alege poziția** pe fiecare document. Mergi la pagina dorită și trasează chenarul sau apasă pe un câmp de semnătură liber, marcat cu verde. Poți pregăti o singură semnătură nouă per PDF în același lot. Redesenarea chenarului înlocuiește selecția anterioară.
3. **Ajustează aspectul** din **Setări aspect semnătură**. Alege ce apare lângă numele din certificat, inclusiv data, motivul, locația și datele de contact. Poți ajusta mărimea textului, culorile, conturul și sigla. Textul este vectorial și acceptă diacritice românești. Dacă desenul este orientat lateral, apasă **↻ Semnătură** până obții orientarea dorită.
4. **Selectează certificatul.** Conectează tokenul, alege driverul și apasă **Citește certificate (fără PIN)**. Verifică numele titularului.
5. **Apasă Verifică lotul și semnează.** Selectează fiecare rând pentru a vedea detaliul pregătit sau motivul blocării. Folosește **Înapoi** pentru corecții.
6. **Introdu PIN-ul** în câmpul central. Caracterele sunt mascate. Conturul verde indică faptul că ai completat câmpul. Tokenul verifică PIN-ul după ce apeși **Semnează**. Dacă lotul este incomplet, aplicația cere confirmare înainte de a continua cu documentele pregătite.
7. **Verifică rezultatele** în subfolderul `Semnate` al fiecărui director sursă. Fișierele originale rămân intacte.

## Documente deja semnate

Dacă primești o planșă semnată de un colaborator, folosește PDF-ul original primit de la acesta. Pentru un document certificat care permite completarea formularelor, alege un câmp de semnătură liber existent.

| Ce vezi în aplicație | Ce poți face |
|---|---|
| Fără chenar | Revino la document și selectează zona de semnare. |
| Textul nu încape sau sigla lipsește | Mărește chenarul, micșorează fontul ori verifică imaginea din setări. |
| Chenarul intersectează o semnătură | Alege o zonă liberă fără a acoperi semnăturile existente. |
| Fișierul s-a schimbat după selecție | Reîncarcă documentul și redesenează chenarul. |
| Semnătură anterioară deteriorată | Reia semnarea de la original. Versiunea nouă nu poate repara o semnătură deja deteriorată. |
| Document criptat, blocat sau imposibil de verificat | Cere emitentului o versiune care permite semnarea. |

**Limitele verificării locale.** Aplicația folosește RSA cu SHA-256 și verifică integritatea criptografică și modificările PDF detectate. Nu verifică încrederea în lanțul de certificate, revocarea, statutul calificat sau validitatea pe termen lung. Data afișată corespunde pregătirii reviziei pentru aprobare. Aplicația nu solicită o marcă temporală externă.

## Teste pentru dezvoltatori

Din sursele proiectului, cu mediul Python activ, rulează testele cu un certificat temporar și un token simulat.

```bash
python -m unittest -v test_signing test_interface
```

Testul interfeței necesită o sesiune grafică. Pentru verificări pe propriile documente, pune PDF-urile în folderul local `tst` și rulează `python check_tst.py`. Scriptul lucrează pe copii temporare. Dacă `pdftoppm` este disponibil în `PATH`, testele verifică randarea și cu Poppler.

## ☕ Susține proiectul

Am creat PDF e-Sign pentru a reduce timpul petrecut cu semnarea documentațiilor de proiectare. Dacă aplicația te-a ajutat să predai un dosar mai repede, poți [să-mi faci cinste cu o cafea](https://buymeacoffee.com/ionutanton). Mulțumesc pentru sprijin!

## 📄 Licență

Acest proiect este licențiat sub **[Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0)](https://creativecommons.org/licenses/by-nc/4.0/deed.ro)**.

**Pe scurt, ai libertatea să:**

- **Partajezi** — să copiezi și să redistribui materialul în orice mediu sau format.
- **Adaptezi** — să remixezi, să transformi și să construiești pe baza materialului.

**Sub următoarele condiții:**

- 👤 **Atribuire** — Trebuie să oferi creditul corespunzător, să oferi un link către licență și să indici dacă ai făcut modificări.
- 🚫 **Necomercial** — Nu poți utiliza materialul în scopuri comerciale.

Pentru utilizare comercială sau distribuție integrată în produse plătite, vă rugăm să contactați autorul proiectului pentru a obține o licență separată.
