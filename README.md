# PDF e-Sign v1.04

Semnează un lot de planșe și documente PDF cu un singur PIN. Alege poziția semnăturii, verifică fiecare cartuș și salvează copiile în folderul `Semnate` de lângă fiecare original.

**[Descarcă PDF e-Sign v1.04 pentru Windows și Linux (ZIP)](https://github.com/ionutanton/pdf-e-signer/releases/download/v1.04/pdf-e-sign-v1.04.zip)** · [Pagina versiunii v1.04](https://github.com/ionutanton/pdf-e-signer/releases/tag/v1.04)

[Instalare](#instalare) · [Semnarea unui lot](#semnarea-unui-lot) · [Navigare](#navigare) · [Repararea documentelor blocate](#repararea-documentelor-blocate) · [Documente deja semnate](#documente-deja-semnate)

Aplicația procesează documentele local. Ai nevoie de un token USB cu driver PKCS#11 și un certificat RSA.

## Noutăți în v1.04

- **Poziționare pe planșe.** Mărește zona cartușului, rotește vizualizarea paginii și ajustează chenarul. Textul se adaptează automat la spațiul disponibil.
- **Copiere după format.** Grupează planșele de aceleași dimensiuni și aplică poziția semnăturii pe documentele bifate.
- **Verificare înainte de PIN.** Parcurge documentele cu săgețile sau rotița. Vezi zona din jurul semnăturii, eventualele suprapuneri și motivul fiecărei blocări.
- **Recuperare și raportare.** Repară în copii o eroare cunoscută de afișare PDF, reia doar documentele eșuate și exportă rezultatele în CSV.

## Instalare

Instalează driverul PKCS#11 al tokenului și extrage arhiva ZIP într-un folder local. Instalatorul descarcă dependențele de pe internet.

> **Actualizare de la o versiune anterioară**
> Închide aplicația, copiază fișierele din arhivă peste versiunea instalată și rulează din nou instalatorul. Păstrează `signature_settings.json` și folderul `python_env`.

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

1. **Adaugă PDF-urile** prin glisare sau cu butonul **Adaugă**. Conectează tokenul, alege driverul, apasă **Citește certificate (fără PIN)** și verifică numele titularului.
2. **Alege pagina.** Dacă planșa este orientată lateral, apasă **Rotire pagină** înainte de a desena. Rotația schimbă doar vizualizarea. Chenarele existente rămân fixate pe planșă.
3. **Trasează chenarul** sau selectează un câmp liber marcat cu verde. Trage din interior pentru a muta chenarul și de un colț pentru a-l redimensiona. Un chenar nou îl înlocuiește pe cel anterior, inclusiv pe altă pagină din același PDF.
4. **Ajustează aspectul** din **Setări aspect semnătură**. Poți alege textul, sigla, culorile și conturul. Opțiunea **Adaptează textul la chenar** alege cel mai mare font care încape între 4 și 36 pt. Debifeaz-o pentru o mărime fixă.
5. **Copiază poziția**, dacă ai mai multe planșe similare. Lista le grupează după dimensiunile primei pagini, rotunjite la milimetru, separat pe orientări. Alege un format sau bifează individual fișierele și apasă **Aplică la bifate**. Se copiază numărul paginii, poziția față de colțul stânga-sus, dimensiunile și orientarea semnăturii. Dacă pagina lipsește sau chenarul nu încape, primești un avertisment și poziția anterioară se păstrează.
6. **Apasă Verifică lotul și semnează.** Selectează fiecare document pentru a vedea cartușul sau motivul blocării. Detaliul acoperă de trei ori lățimea și de trei ori înălțimea semnăturii, în limita foii. Folosește **Înapoi** pentru corecții.
7. **Introdu PIN-ul și apasă Semnează.** Dacă lotul este incomplet, confirmă separat continuarea cu documentele pregătite. Verifică rezultatele în `Semnate`. Dacă `A01_semnat.pdf` există, următoarea copie va fi `A01_semnat_2.pdf`.

> **Bifele controlează doar copierea poziției.** Verificarea lotului include toate documentele cu chenar. Debifarea unui PDF care are deja chenar nu îl exclude de la semnare.

## Navigare

| Unde | Comandă | Rezultat |
|---|---|---|
| Lista principală și verificarea lotului | ↑ / ↓ sau rotița mouse-ului | Selectează documentul anterior sau următor |
| Previzualizare | Rotița mouse-ului | Derulează planșa mărită sau schimbă pagina când aceasta încape pe verticală |
| Previzualizare | Ctrl + rotiță | Mărește sau micșorează în jurul cursorului |
| Previzualizare | Trage cu butonul drept sau cel din mijloc | Deplasează planșa |
| Previzualizare | Încadrează pagina | Readuce întreaga pagină în fereastră |
| Previzualizare | Rotire pagină | Rotește vizualizarea cu 90° în sens orar |
| PDF cu mai multe pagini | Bara verticală din dreapta | Trece direct la altă pagină |

## Reluare și raport CSV

După corecții, apasă **Reia eșuate** pentru a verifica din nou doar fișierele blocate sau eșuate din ultimul lot. **Raport CSV** salvează sursa, pagina, starea, rezultatul, eroarea și calea copiei reparate. Exportă raportul înainte să începi un lot nou sau să închizi aplicația.

## Repararea documentelor blocate

Dacă verificarea identifică două declarații de afișare incompatibile `/PageMode` (`/UseOC` urmată de `/UseThumbs`), rândul apare ca **Blocat · reparabil**. **Reparare automată cu notificare** este bifată implicit la pornire. Pentru reparare manuală, debifează opțiunea înainte de verificare și apasă **Repară documentele blocate** în fereastra de verificare.

Aplicația păstrează originalul, compară aspectul paginilor și salvează o copie nesemnată în `Reparate` lângă original, fără suprascriere. Exclude PDF-urile deja semnate, criptate, cu formulare sau revizii multiple. Celelalte erori rămân vizibile. Verifică rezultatul marcat **Pregătit · copie reparată** înainte de PIN. Copia rămâne pe disc și dacă renunți la semnare. Fișierul semnat ajunge în `Semnate` lângă original. CSV-ul include separat calea copiei reparate.

## Documente deja semnate

Aplicația adaugă o revizie PDF și verifică integritatea semnăturilor anterioare înainte și după semnare. Conturul portocaliu marchează câmpurile de semnătură deja folosite. O imagine lipită pe pagină fără câmp PDF nu este detectată ca semnătură.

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

### Drepturi

- **Partajezi** — să copiezi și să redistribui materialul în orice mediu sau format.
- **Adaptezi** — să remixezi, să transformi și să construiești pe baza materialului.

### Condiții

- 👤 **Atribuire** — Trebuie să oferi creditul corespunzător, să oferi un link către licență și să indici dacă ai făcut modificări.
- 🚫 **Necomercial** — Nu poți utiliza materialul în scopuri comerciale.

Pentru utilizare comercială sau distribuție integrată în produse plătite, vă rugăm să contactați autorul proiectului pentru a obține o licență separată.
