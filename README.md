# JWKS Server — Project 3

Flask and SQLite JWKS server with AES-GCM encrypted RSA private keys, user registration with Argon2 password hashes, authenticated JWT issuance, successful-authentication logging, and a per-client sliding-window rate limit.

## Configure and run

Python 3.10+ is recommended. Set `NOT_MY_KEY` to a private passphrase before starting the server. The app derives a 256-bit AES key from this value; a 32-byte value is used directly. Keep the value outside source control. Existing plaintext key databases from Project 2 must be moved aside so the server can create encrypted keys; do not use legacy plaintext private-key records.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export NOT_MY_KEY='replace-with-a-long-random-secret'
python3 main.py
```

The server listens on port 8080 and uses `totally_not_my_privateKeys.db` in its working directory. The database is ignored by Git.

## Endpoints

- `GET /.well-known/jwks.json` returns unexpired public keys.
- `POST /register` accepts `{"username":"alice","email":"alice@example.com"}` and returns a generated UUIDv4 password. Duplicate usernames or email addresses return `409`.
- `POST /auth` accepts HTTP Basic credentials or JSON `{"username":"alice","password":"..."}`. A supplied password is checked against the user's Argon2 hash. For compatibility with the original JWKS server and the course Gradebot, requests without credentials can still receive a JWT. Successful responses create an `auth_logs` row; registered users also have `last_login` updated.
- `POST /auth` is limited to 10 requests per second per client IP; excess requests return `429`.

## Tests

Run `pytest -v --cov=main --cov-report=term-missing`. Set `NOT_MY_KEY` before running tests because key encryption is required during database initialization.

## Database and secret handling

RSA private-key PEM is encrypted with AES-256-GCM. Each stored blob contains a fresh 12-byte nonce followed by authenticated ciphertext. The encryption key is loaded from `NOT_MY_KEY` and never stored in the database. User passwords are stored only as Argon2 hashes. Never commit real secrets or production database files.
