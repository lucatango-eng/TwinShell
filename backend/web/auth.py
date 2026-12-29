"""Autenticazione in locale (RF-01): classi User e AuthManager del diagramma UML.

Questo modulo non conosce Flask: riceve stringhe e restituisce token o utenti.
Così le regole di accesso si possono provare senza avviare il server web, e app.py
resta responsabile solo di richieste, cookie e pagine.

UTENTE DEMO (solo per sviluppo ed esame):
    username: impiegato
    password: twinshell2026

Per cambiare gli utenti senza toccare il codice ci sono due strade:

1. Variabili d'ambiente TWINSHELL_DEMO_USER e TWINSHELL_DEMO_PASSWORD.

2. Un file JSON, indicato da TWINSHELL_USERS_FILE, che contiene solo hash:
       [{"user_id": "1", "username": "mario@azienda.it", "password_hash": "scrypt:..."}]
   Se il file è indicato, l'utente demo NON viene creato.
   Per generare un hash (la password viene chiesta senza mostrarla):
       python -c "from getpass import getpass; from werkzeug.security import generate_password_hash as g; print(g(getpass()))"
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass, field
from threading import Lock

from werkzeug.security import check_password_hash, generate_password_hash


# frozen=True: rende la classe immutabile, così non si può cambiare la password di un utente in memoria.
@dataclass(frozen=True)                                                                         #genera da solo il costruttore a partire dai campi elencati
class User:
    user_id: str
    username: str
    # repr=False: così l'hash non compare per sbaglio in un print o in un log.
    password_hash: str = field(repr=False)

    def check_password(self, pwd: str) -> bool:
        # L'hash non si può invertire: si ricalcola quello della password ricevuta, con lo
        # stesso salt, e si confrontano i due in tempo costante. Chi rubasse gli hash
        # non avrebbe le password.
        return check_password_hash(self.password_hash, pwd)


class AuthManager:                                                                                      #responsabile di utenti e sessioni (RF-01), le sessioni sono presenti sul server
                                                                                                        #non sul cookie: per questo il logout può annullarle davvero, anche se qualcuno avesse copiato il token
    def __init__(self, users: list[User], session_timeout: int = 3600) -> None:
        self.session_timeout = session_timeout
        self._users = {self._normalizza(u.username): u for u in users}
        # token -> (utente, istante di scadenza). In memoria basta per il prototipo; con più
        # processi server servirebbe un archivio condiviso, per esempio Redis o un database.
        self._sessions: dict[str, tuple[User, float]] = {}
        # Flask serve ogni richiesta in un thread: il lock evita che due accessi
        # contemporanei modifichino insieme il dizionario.
        self._lock = Lock()
        # Hash di una password che nessuno conosce: serve a login() contro il timing attack.
        self._hash_fittizio = generate_password_hash(secrets.token_urlsafe(16))

    @staticmethod
    def _normalizza(username: str) -> str:
        # "Impiegato " e "impiegato" sono la stessa persona.
        return username.strip().lower()

    def login(self, username: str, pwd: str) -> str | None:                                             #restituisce un nuovo token se le credenziali sono giuste, altrimenti None
        user = self._users.get(self._normalizza(username))
        if user is None:
            # Contromisura al timing attack: calcolare un hash è lento di proposito. Se per gli
            # utenti inesistenti rispondessimo subito, il tempo rivelerebbe quali esistono.
            check_password_hash(self._hash_fittizio, pwd)
            return None
        if not user.check_password(pwd):
            return None

        # secrets e non random: servono 32 byte (256 bit) che nessuno possa prevedere.
        token = secrets.token_urlsafe(32)
        # monotonic() e non time(): cambiare l'orario del computer non allunga le sessioni.
        adesso = time.monotonic()
        with self._lock:
            # Eliminiamo le sessioni scadute, altrimenti il dizionario crescerebbe sempre.
            self._sessions = {t: s for t, s in self._sessions.items() if s[1] > adesso}
            self._sessions[token] = (user, adesso + self.session_timeout)
        return token

    def logout(self, token: str | None) -> None:
        # Un token sconosciuto non è un errore: l'utente voleva uscire ed è già fuori.
        with self._lock:
            self._sessions.pop(token, None)

    def is_authenticated(self, token: str | None) -> bool:
        return self.get_user(token) is not None

    def get_user(self, token: str | None) -> User | None:                                               #restituisce l'utente del token, oppure None se è sconosciuto o scaduto
        with self._lock:
            sessione = self._sessions.get(token)
            if sessione is None:
                return None
            user, scadenza = sessione
            # La scadenza si controlla qui, sul server: quella del cookie dipende dal
            # browser, che l'utente può modificare.
            if time.monotonic() >= scadenza:
                del self._sessions[token]
                return None
            return user


def carica_utenti() -> list[User]:                                                                      #legge gli utenti dal file JSON, oppure crea l'utente demo se non c'è il file
    percorso = os.environ.get("TWINSHELL_USERS_FILE")
    if percorso:
        # Se il file manca o è sbagliato il server non parte: meglio un errore
        # evidente che riattivare di nascosto l'utente demo.
        with open(percorso, encoding="utf-8") as f:
            return [
                User(str(u["user_id"]), u["username"], u["password_hash"])
                for u in json.load(f)
            ]

    username = os.environ.get("TWINSHELL_DEMO_USER", "impiegato")
    password = os.environ.get("TWINSHELL_DEMO_PASSWORD", "twinshell2026")
    return [
        User('1', 'p.caldarazzo', 'scrypt:32768:8:1$3EfQOSkkU3wvoHOf$b4b6ae90f4ec174d925a423e1e81b7f267c571392d196f1d21b218c8bc862dc42a609f0961a30059d27be64466887013322ffe24449caaa151f9447b72c8ea62'),
        User('2', 'j.maggiulli', 'scrypt:32768:8:1$fYyqmnOkw00jGaCU$fb0ab394d1a438de1b032b2d54a9bb943a451c16143739c86e8438c723cb79336ca4473d067bd11cbe7e75d7d35b50736f9305f1c6dbbf85b824dae275dbfef3'),
        User('3', 'd.paciolla', 'scrypt:32768:8:1$KphxE6vrmEb07ncG$32efad89dd0b9d173903ee3727d5ae11d0acb61206929e939638c0cb374d8b2c682b7f649b488fc92f4c6de66b85056a0f47f8b7dff3f87e833d4c79db0bf209'),
        User('4', 'l.tango', 'scrypt:32768:8:1$VhB361TEIc2fY9ML$94be2a555481cd06c080acef632ec8fad017fb952a0650d47727125bf8cf548f6e83370c83a0b40dc5850f58f89e5074eca20413a89e479c03b20ba4afda9fe5'),
        User("5", username, generate_password_hash(password)),
    ]


def crea_auth_manager() -> AuthManager:                                                                 #legge la durata della sessione dalle variabili d'ambiente e crea l'oggetto AuthManager
    timeout = int(os.environ.get("TWINSHELL_SESSION_TIMEOUT", 3600))
    return AuthManager(carica_utenti(), session_timeout=timeout)
