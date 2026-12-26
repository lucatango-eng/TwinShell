#REGOLE/POLICIES DI ISOLAMENTO DEI CONTAINER

#rappresenta il file in cui i valori di config.py vengono letti in Docker.
#al posto di scrivere a mano docker run --network none --cpus 1 --memory 512m --pids-limit 128 --cap-drop ALL --user 65534:65534 twinshell/sandbox:1.0.0
#scrive da solo in python i valori
#prende i valori da config.py e li trasforma in opzioni docker senza scrivere ogni volta docker run


#--------------------------------------------------------------------------------------------
#BLOCCO 1: import vari e definizione etichette Docker su linguaggio Python
from __future__ import annotations
from backend.config import Settings    #sfrutto la classe Settings di config.py per leggere i valori di configurazione
from backend.orchestrator.models import EnvironmentKind  #Serve per scrivere nelle etichette se il container è una FILE_SANDBOX o una DB_REPLICA

#Etichette Docker (coppie nome-valore che servono solamente a noi per identificare i container)
LABEL_MANAGED = "twinshell.managed"   #"l'ha creato TwinShell"
LABEL_SCAN = "twinshell.scan_id" #"appartiene a questa scansione"
LABEL_KIND = "twinshell.kind" #"che tipo di container è"

#In Linux, l'utente con UID 65534 è l'utente "nobody", che non ha privilegi. In questo modo, il container non può fare nulla di pericoloso. Non può essere root
SANDBOX_USER = "65534:65534"   # nobody: nessun privilegio nel container
POSTGRES_UID = 70              



#--------------------------------------------------------------------------------------------
#BLOCCO 2: Funzione Labels
def labels(scan_id: str, kind: EnvironmentKind) -> dict[str, str]:
    """Etichette usate per ritrovare (e rimuovere) tutto ciò che appartiene a una scansione."""
    return {LABEL_MANAGED: "true", LABEL_SCAN: scan_id, LABEL_KIND: kind.value}
#Funzione che restituisce un dizionario con le etichette da applicare al container, in base all'ID della scansione e al tipo di ambiente (FILE_SANDBOX o DB_REPLICA).
#Docker accetta solo testi come valori delle etichette, quindi è "true" e non True, e kind.value è una stringa che rappresenta il tipo di ambiente.
#Grazie a questa funzione, orchestratore può facilmente trovare tutti i container che appartengono a una scansione specifica e sapere che tipo di ambiente sono tramite le etichette.


#--------------------------------------------------------------------------------------------
#BLOCCO 3: Funzione Common, aggiungo opzioni specifiche, oltre a quelle di default, per i container che orchestratore crea per le scansioni. Queste opzioni sono quelle che garantiscono l'isolamento e la sicurezza dei container.
#regolamento comune di tutti i container di TwinShell
def _common(settings: Settings) -> dict:
    return {
        # perRNF-09: limiti di risorse
        "nano_cpus": settings.sandbox_nano_cpus, #limite CPU
        "mem_limit": settings.sandbox_memory_bytes, #limite RAM
        "memswap_limit": settings.sandbox_memory_bytes,  # niente swap oltre il limite RAM (il limite sarebbe raggirabile altrimenti)
        "pids_limit": settings.sandbox_pids_limit,        # blocca le fork bomb, fissa numeromassimo di processi che il container può creare
        # Definisco container non privilegiato (un container privilegiato può fare cose pericolose, come montare filesystem dell'host o cambiare l'UID del processo)
        "privileged": False,
        "cap_drop": ["ALL"], 
        "security_opt": ["no-new-privileges:true"], #Impedisce a qualunque processo di guadagnare privilegi durante l'esecuzione,
        "ipc_mode": "private", #ogni container ha il suo Inter-Process Communication (IPC) namespace, quindi non può comunicare con altri container tramite IPC
        # L orchestratore gestisce il ciclo di vita: nessun riavvio automatico
        "restart_policy": {"Name": "no"}, #Se il container si ferma o va in crash, Docker non lo riavvia
        "auto_remove": False, #docker non cancella automaticamente il container quando si ferma, così orchestratore può leggere i log e capire perché si è fermato
        # Limita i log che un file malevolo può scrivere sul disco dell'host
        "log_config": {"type": "json-file", "config": {"max-size": "5m", "max-file": "1"}}, #per evitare che malware scriva troppi log e riempia il disco dell'host, limito i log a 5MB e 1 file di log
    }


#--------------------------------------------------------------------------------------------
#BLOCCO 4: Perché il runner scelga l'interprete giusto, deve sapere l'estensione del file originale. Questa funzione restituisce l'estensione del file originale, ripulita da caratteri strani e minuscola. Se il nome del file non è valido, restituisce una stringa vuota.
def safe_extension(filename: str | None) -> str:    #il parametro può essere un testo oppure None, perché alcuni client non inviano il nome del file, restituisce una stringa
    """Estensione originale ripulita: serve al runner per scegliere l'interprete."""
    if not filename or "." not in filename: 
        return ""
    ext = filename.rsplit(".", 1)[1].lower()     #rsplit divide il testo sul punto, [1] prende l'ultima parte, che è l'estensione, e la converte in minuscolo conlower
    return ext if ext.isalnum() and len(ext) <= 8 else ""  #max 8 caratteri di estensione


#--------------------------------------------------------------------------------------------
#BLOCCO 5: funzione che unisce tutto per ANALISI FILE 
def file_sandbox_options(settings: Settings, scan_id: str, name: str, extension: str = "") -> dict:
    """RF-06: ambiente isolato dedicato a un solo file."""
    opts = _common(settings) #Chiama il blocco 3 e ottiene il dizionario con le regole comuni. È un dizionario nuovo a ogni chiamata
    opts.update(   #aggiunge al dizionario tutte le coppie chiave-valore tra parentesi graffe
        {
            "image": settings.sandbox_image,#USARE IMMAGINE DOCKER nella cartella sandbox
            "name": name, #nome del container (docker ps)
            "labels": labels(scan_id, EnvironmentKind.FILE_SANDBOX), #per riconoscere il container come appartenente a una scansione e come FILE_SANDBOX
            "user": SANDBOX_USER, #stabilisce utente del container come nobody (nessun privilegio)
            # Nessuna interfaccia di rete: il file non può raggiungere host esterni
            # né altri container (fuga di dati / movimento laterale). (FONDAMENTALE PER ISOLAMENTO)
            "network_mode": "none",
            "tmpfs": {"/tmp": f"rw,noexec,nosuid,size={settings.sandbox_tmpfs_size}"}, #per evitare che il file scriva su disco dell'host, gli do un filesystem temporaneo in RAM, con dimensione limitata e senza permessi di esecuzione o setuid
            "ulimits": [{"Name": "nofile", "Soft": 256, "Hard": 256}],  #nofile è il numero massimo di file aperti contemporaneamente da un processo: 256. Limita i programmi che aprono migliaia di file per esaurire le risorse del sistema.
            "environment": { #Variabili d'ambiente passate al container: è il modo in cui l'orchestratore "parla" al runner dentro la sandbox.
                "OBSERVATION_SECONDS": str(settings.file_observation_seconds), #per quanto tempo eseguire il file (RNF-06). Il runner, allo scadere, uccide il processo da solo (RF-07)
                "SAMPLE_EXT": extension,
            },
        }
    )
    return opts


#--------------------------------------------------------------------------------------------
#BLOCCO 6: funzione che unisce tutto per ANALISI DB, crea un container replica del database, con dati in RAM e senza accesso a Internet. Il container è avviato come utente postgres (UID 70) e non può cambiare utente perché ha cap_drop ALL. L'entrypoint del container deve essere scritto in modo che non cambi utente.
#viene analizzato dal motore SQLI
def db_replica_options(
    settings: Settings,
    scan_id: str,
    name: str,
    network: str,
    db_name: str,
    db_user: str,
    db_password: str,
) -> dict:
    """RF-08: replica effimera del database su una rete interna senza uscita verso Internet."""
    opts = _common(settings)
    opts.update(
        {
            "image": settings.db_image,
            "name": name,
            "labels": labels(scan_id, EnvironmentKind.DB_REPLICA),
            # Avviato direttamente come utente postgres: con cap_drop ALL
            # l'entrypoint non può cambiare utente, quindi non deve farlo.
            "user": f"{POSTGRES_UID}:{POSTGRES_UID}",
            "network": network,
            # Dati solo in RAM: alla rimozione del container non resta nulla (RU-04)
            "tmpfs": {
                "/var/lib/postgresql/data": (
                    f"rw,nosuid,size={settings.db_data_tmpfs_size},uid={POSTGRES_UID},gid={POSTGRES_UID}"
                ),
                "/var/run/postgresql": f"rw,nosuid,size=1m,uid={POSTGRES_UID},gid={POSTGRES_UID}",
                "/tmp": "rw,noexec,nosuid,size=16m",
            },
            "environment": {
                "POSTGRES_DB": db_name,
                "POSTGRES_USER": db_user,
                "POSTGRES_PASSWORD": db_password,
                "PGDATA": "/var/lib/postgresql/data",
            },
        }
    )
    return opts


#--------------------------------------------------------------------------------------------
#BLOCCO 7: costruzione rete privata per i container di una scansione. La rete è interna, senza accesso a Internet, e viene distrutta alla fine della scansione. Il nome della rete è unico per ogni scansione, così che più scansioni possano essere eseguite contemporaneamente senza interferire tra loro.
def internal_network_options(scan_id: str) -> dict:  #Riceve solo lo scan_id, perché serve unicamente per le etichette. Il nome della rete non c'è: lo passa orchestrator.py
    """Rete per-scansione con ``internal=True``: nessun instradamento verso l'esterno."""
    return {
        "driver": "bridge", #Il driver è il tipo di rete. bridge è quello standard di Docker. Docker crea sullhost uno switch virtuale e un bridge di rete, e collega i container a questo switch. I container possono comunicare tra loro, ma non con l'host o Internet.
        "internal": True, #come detto prima docker non crea l'uscita verso Internet, quindi i container non possono fare richieste HTTP o DNS verso l'esterno. Questo è fondamentale per l'isolamento dei container.
        "labels": labels(scan_id, EnvironmentKind.DB_REPLICA),  #Le reti, come i container, restano se nessuno le cancella, assegno "etichette" anche alla rete
    }


