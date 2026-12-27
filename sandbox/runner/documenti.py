#Controllo di PDF e documenti Office nella sandbox TwinShell.

#Un documento non è un programma: non si esegue, si guarda che cosa contiene. Si cercano
#gli elementi "attivi", cioè le parti che possono far partire qualcosa quando l'utente lo
#apre: macro, codice JavaScript, avvio di programmi, modelli scaricati da Internet.

#Il risultato esce nei log, dove lo legge telemetry.py:
#    [twinshell] SOSPETTO: ...   diventa un evento e conta nel punteggio
#    [twinshell] NOTA: ...       informazione utile, non conta nel punteggio


import re
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib

MB = 1024 * 1024
# Un file di pochi KB può decomprimersi in molti GB ("zip bomb"): oltre il limite ci si ferma.
LIMITE_PARTE = 20 * MB
LIMITE_TOTALE = 100 * MB

FIRMA_ZIP = b"PK\x03\x04"                          # .docx .xlsx .pptx .docm .xlsm .pptm
FIRMA_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"    # .doc .xls .ppt


def scrivi(testo: str) -> None:
    print(f"[twinshell] {testo}", flush=True)


#--------------------------------------------------------------
# BLOCCO PDF
def testo_del_pdf(dati: bytes) -> tuple[bytes, bool]: #prepara il testo in cui cercare
    """Restituisce la struttura del PDF e se è stato possibile leggerla tutta.

    Le immagini e il testo delle pagine si saltano: sono dati compressi, in cui una sigla
    come /JS può comparire per caso. Si aprono solo gli "object stream" (/ObjStm), i
    contenitori compressi in cui un PDF può nascondere parte della propria struttura.
    """
    parti = []
    completo = True
    aperti = 0
    posizione = 0
    for inizio in re.finditer(rb"(?<!end)stream\r?\n", dati):
        if inizio.start() < posizione:
            continue  # la parola "stream" era dentro un blocco già saltato
        fine = dati.find(b"endstream", inizio.end())
        if fine == -1:
            break
        prima = dati[posizione:inizio.start()]
        parti.append(prima)
        descrizione = decodifica_nomi(prima[prima.rfind(b"obj"):])
        if b"/ObjStm" in descrizione:
            try:
                blocco = zlib.decompressobj().decompress(dati[inizio.end():fine], LIMITE_PARTE)
                parti.append(blocco)
                aperti += len(blocco)
            except zlib.error:
                completo = False
            if aperti > LIMITE_TOTALE:
                completo = False
                break
        posizione = fine
    parti.append(dati[posizione:])
    return decodifica_nomi(b"\n".join(parti)), completo


def decodifica_nomi(dati: bytes) -> bytes:
    """Nei PDF /JavaScript si può scrivere anche /J#61vaScript: si riporta alla forma normale."""
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), dati)


def controlla_pdf(dati: bytes) -> tuple[list[str], list[str]]:
    testo, completo = testo_del_pdf(dati)

    def contiene(*nomi: bytes) -> bool:
        return any(re.search(re.escape(nome) + rb"(?![A-Za-z0-9])", testo) for nome in nomi)

    sospetti, note = [], []
    if contiene(b"/JavaScript", b"/JS"):
        sospetti.append("il PDF contiene codice JavaScript")
    if contiene(b"/Launch"):
        sospetti.append("il PDF può avviare un programma esterno")
    if contiene(b"/EmbeddedFile"):
        note.append("il PDF contiene file allegati")
    if contiene(b"/Encrypt"):
        note.append("il PDF è cifrato: controllo parziale")
    if not completo:
        note.append("alcune parti del PDF non sono leggibili: controllo parziale")
    return sospetti, note


# ----------------------------------------------------------------------------
#BLOCCO OFFICE


def controlla_office(percorso: str) -> tuple[list[str], list[str]] | None:
    """Formati recenti: un .docx è un archivio zip di file XML. None = zip che non è Office."""
    sospetti, note = [], []
    with zipfile.ZipFile(percorso) as archivio:
        nomi = archivio.namelist()
        if "[Content_Types].xml" not in nomi:
            return None

        # Il progetto VBA è dichiarato anche nell'indice, nel caso il file sia rinominato.
        indice = leggi_parte(archivio, "[Content_Types].xml").lower()
        if any(n.lower().endswith("vbaproject.bin") for n in nomi) or b"vbaproject" in indice:
            sospetti.append("il documento contiene macro VBA")

        letti = 0
        for nome in nomi:
            if not nome.lower().endswith(".rels"):
                continue
            contenuto = leggi_parte(archivio, nome)
            letti += len(contenuto)
            if letti > LIMITE_TOTALE:
                note.append("documento troppo grande: controllo parziale")
                break
            try:
                remoto = ha_contenuto_remoto(contenuto)
            except ET.ParseError:  # parte rovinata: non deve far perdere ciò che si è già trovato
                note.append("alcune parti del documento non sono leggibili: controllo parziale")
                break
            if remoto:
                sospetti.append("il documento scarica un modello o un oggetto da Internet")
                break

        if any("/embeddings/oleobject" in n.lower() for n in nomi):
            note.append("il documento contiene oggetti incorporati")
    return sospetti, note


def leggi_parte(archivio: zipfile.ZipFile, nome: str) -> bytes:
    with archivio.open(nome) as f:
        return f.read(LIMITE_PARTE)


def ha_contenuto_remoto(xml: bytes) -> bool:
    """Cerca modelli e oggetti caricati da un altro computer all'apertura.

    I normali link su cui l'utente può cliccare (hyperlink) non contano.
    """
    for relazione in ET.fromstring(xml):
        tipo = relazione.get("Type", "").rsplit("/", 1)[-1]
        destinazione = relazione.get("Target", "").strip().lower()
        if tipo in ("attachedTemplate", "oleObject", "frame") and destinazione.startswith(
            ("http://", "https://", "ftp://", "mhtml:", "\\\\", "file://\\\\", "file:///\\\\")
        ):
            return True
    return False


def controlla_office_vecchio(dati: bytes) -> tuple[list[str], list[str]] | None:
    """Formati fino al 2003: i nomi delle parti interne sono scritti in UTF-16."""

    def contiene(nome: str) -> bool:
        return nome.encode("utf-16-le") in dati

    if contiene("EncryptedPackage"):
        return [], ["il documento è protetto da password: contenuto non controllabile"]
    if not any(contiene(n) for n in ("WordDocument", "Workbook", "PowerPoint Document")):
        return None  # stesso contenitore, ma non è un documento Office
    sospetti, note = [], []
    if contiene("_VBA_PROJECT"):
        sospetti.append("il documento contiene macro VBA")
    if contiene("Ole10Native"):
        note.append("il documento contiene oggetti incorporati")
    return sospetti, note


# --------------------------------------------------------------------------- 
#avvio


def main(percorso: str) -> int:
    with open(percorso, "rb") as f:
        dati = f.read()
    try:
        if dati.startswith(FIRMA_ZIP):
            risultato = controlla_office(percorso)
        elif dati.startswith(FIRMA_OLE):
            risultato = controlla_office_vecchio(dati)
        else:
            risultato = controlla_pdf(dati)
    except Exception as errore:
        # Un documento rovinato, anche apposta, non deve sembrare un guasto della sandbox.
        scrivi(f"NOTA: documento danneggiato, controllo non completato ({type(errore).__name__})")
        return 0

    if risultato is None:
        scrivi("formato non analizzabile")
        return 0
    sospetti, note = risultato
    for testo in sospetti:
        scrivi(f"SOSPETTO: {testo}")
    for testo in note:
        scrivi(f"NOTA: {testo}")
    if not sospetti:
        scrivi("nessun contenuto attivo trovato nel documento")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
