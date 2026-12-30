# 🔐 Encrypted File Transfer

**An encrypted client-server file transfer system: a multi-client server in Python, a client in C++20, and a custom binary protocol over TCP that connects them.**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![C++](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![Crypto](https://img.shields.io/badge/Crypto-RSA%20%2B%20AES--256-2E7D32)
![Tests](https://img.shields.io/badge/Tests-258%20passing-brightgreen)

The client registers with the server, exchanges keys, encrypts its files and sends them in packets. The server decrypts each file, and the file is accepted only after both sides agree on its checksum.

The main idea behind the project is **defensive programming**: neither side trusts what arrives from the network. Every size, name, key and packet number is checked before it's used, and a transfer that fails in the middle never damages a file that is already stored.

## Highlights

- **Hybrid encryption** - a new AES-256 key for every session, delivered with RSA-OAEP. File contents never travel in plain text.
- **Many clients at once** - one thread with a `selectors` event loop and a separate buffer for each connection, so a slow client doesn't block the others.
- **Safe file replacement** - a new version waits in a separate folder until the client confirms its checksum. If the transfer fails, the last verified version is still there.
- **Fault tolerance** - automatic retries, reconnection without registering again, and recovery when the server restarts. One bad file doesn't stop the rest of the batch.
- **Tested against attacks** - path traversal, a header that announces 4 GB, garbage requests, packets out of order, a stolen identity and a malicious server.

## Research paper

📄 **[Security analysis](security-analysis.pdf)** - the full research paper on the protocol's weaknesses, with attacks, fixes and DREAD scores (in Hebrew and English). It describes the original version, `v1.0`.

## How it works

```mermaid
sequenceDiagram
    participant C as Client (C++)
    participant S as Server (Python)

    Note over C,S: Registration and key exchange
    C->>S: 825 Register (name)
    S-->>C: 1600 Client ID (UUID)
    Note left of C: Creates an RSA key pair
    C->>S: 826 Public key
    Note right of S: Creates an AES-256 key
    S-->>C: 1602 AES key, encrypted with RSA

    Note over C,S: File transfer
    loop For every packet of 64 KB
        C->>S: 828 Encrypted packet
    end
    Note right of S: Decrypts, saves as pending
    S-->>C: 1603 Checksum
    alt The checksums match
        C->>S: 900 Approve
        Note right of S: Replaces the old version
        S-->>C: 1604 Acknowledge
    else They don't match
        C->>S: 901 Send again (up to 3 times)
        Note over C,S: After the 4th failure the client sends 902 and gives up
    end
```

On the next runs the client reconnects (request 827) with the RSA key it saved, and gets a new AES key.

### The protocol

Binary, little-endian, over TCP. Every message is a fixed header followed by a payload:

| Message | Header fields | Size |
|---|---|---|
| Request | client ID (16), version (1), code (2), payload size (4) | 23 bytes |
| Response | version (1), code (2), payload size (4) | 7 bytes |

<details>
<summary><b>All the request and response codes</b></summary>

| Request | Meaning | | Response | Meaning |
|---|---|---|---|---|
| 825 | Register | | 1600 | Registered, here is your ID |
| 826 | Send a public key | | 1601 | Registration failed |
| 827 | Reconnect | | 1602 | Encrypted AES key |
| 828 | File packet | | 1603 | File received, here is its checksum |
| 900 | Checksum is correct | | 1604 | Acknowledged |
| 901 | Wrong checksum, sending again | | 1605 | Reconnected, encrypted AES key |
| 902 | Wrong checksum, giving up | | 1606 | Reconnection refused |
| | | | 1607 | General error |

</details>

## Defensive design

| Threat | What the code does |
|---|---|
| Path traversal in a file name | An allowlist of characters, on both sides. A name can't start or end with a dot or a space |
| Memory exhaustion | 10 MB limit on a request, 50 MB on a file. The client limits responses too, in case the server is malicious |
| A lying packet header | Packet order, sizes and file details are checked on every packet |
| Clients that connect and stay silent | Idle connections are closed after 5 minutes |
| Replacing a client's public key | The key can be set only once, so an attacker can't swap it for his own |
| A damaged or interrupted transfer | The file stays pending and is deleted. The verified version isn't touched |
| Two clients with the same file name | Every client has its own folder, named after its UUID |

## Security analysis

I also analysed the protocol as an attacker would and scored each weakness with **DREAD** (the format of *The Art of Software Security Assessment*). Several of these come from the protocol specification itself, so they are documented here and not hidden:

| Weakness | Risk | Status |
|---|:---:|---|
| **Denial of service** - no limit on the number of clients and files | 8.0 | Partly handled: size limits and idle timeout |
| **Information disclosure** - names, IDs, file names and sizes are sent in plain text | 7.8 | Needs TLS |
| **Client impersonation** - the ID and the name are the only identification | 6.6 | Partly handled: the public key can't be replaced. A full fix needs signed requests |
| **Man in the middle** - the exchanged keys aren't authenticated | 6.4 | Needs a server certificate |
| **No integrity protection** - a CRC detects accidents, not attackers | 6.0 | Needs a digital signature |

The specification also required a zero IV for AES-CBC and 1024-bit RSA. A real product should use a random IV, authenticated encryption and longer keys, or simply run over TLS.

## Getting started

### Server

Python 3.12 or newer:

```
cd server
pip install -r requirements.txt
python server.py
```

The server listens on port 1369. To use another port, write its number in a file named `port.info` in the `server` folder.

### Client

Windows, with Visual Studio 2026 and its vcpkg component:

1. Create a **Console App (C++)** project and delete the `.cpp` file that comes with it.
2. Copy the contents of the `client` folder into the project folder, and add all the `.h` and `.cpp` files to the project (**Add > Existing Item**).
3. In the project properties set **C++ Language Standard** to C++20.
4. In the project properties, under **vcpkg**, set **Use Vcpkg Manifest** to **Yes**. This will let Visual Studio install the libraries listed in `vcpkg.json` (cryptopp, boost-asio and boost-json).
5. Build. The first build takes a few minutes, while the libraries are installed.

## Demo - try it yourself

All you need is two terminal windows, one for the server and one for the client.

**1. Prepare the client's folder.** Next to the client's `.exe` (for example in `x64\Debug`) create a file named `transfer.json`:

```json
{
  "server": { "ip": "127.0.0.1", "port": 1369, "client": "Ori" },
  "files": [ "data.bin" ]
}
```

It holds the server's address, the name the client registers with, and the files to send. Now create a binary file of 100 KB in the same folder:

```
python -c "import os; open('data.bin', 'wb').write(os.urandom(102400))"
```

**2. Start the server** in the first window, from the `server` folder:

```
> python server.py
The file port.info doesn't exist, using the default port 1369.
The server is listening on port 1369
```

**3. Run the client** in the second window, from the folder of the `.exe` (its name is the name of your project):

```
> DefensiveClient.exe
Registered as Ori
Sent and verified: data.bin
All the files were sent and verified
```

At the same time the server shows the registration, the key exchange and the file:

```
A client connected from ('127.0.0.1', 60602)
Registered: Ori
Public key received: Ori
File received: data.bin (102400 bytes), cksum 3124177846
File verified: data.bin
```

**4. Look at the files that were created:**

- In the client's folder: `me.info` (the name, the client ID and the private key) and `priv.key` (the same private key). Keep them to yourself.
- In the server's folder: `received_files/<client ID>/data.bin`, identical to the original. The folder's name is the ID from the second line of `me.info`.

**5. Run the client again.** Now it reconnects instead of registering:

```
> DefensiveClient.exe
Reconnected as Ori
Sent and verified: data.bin
All the files were sent and verified
```

`me.info` and `priv.key` didn't change, because the client uses the same ID and the same RSA key. Only the AES key is new.

**6. Add a file that doesn't exist** to the list in `transfer.json` (`"files": [ "data.bin", "missing.txt" ]`) and run it once more. The client skips it, sends the rest and reports the failure:

```
> DefensiveClient.exe
Reconnected as Ori
Sent and verified: data.bin
Skipped: missing.txt
1 of 2 files failed:
  missing.txt - Cannot open the file missing.txt
```

Stop the server with **Ctrl+C**.

## Tests

| | Checks | What they cover |
|---|:---:|---|
| `run_all_tests.py` | 211 | Every part of the server: parsing, encryption, packets, registration, files. Also runs flake8 and ruff |
| `test_end_to_end.py` | 47 | The real client against the real server, and against fake servers that lie, send too much or hang up |

```
pip install flake8 ruff
python tests/run_all_tests.py
python tests/test_end_to_end.py path/to/client.exe
```

## Project structure

```
client/
  main.cpp            Reads transfer.json and sends the files
  Client.*            Registration, reconnection, sending and retries
  Protocol.*          Building requests and parsing responses
  Connection.*        TCP with Boost.Asio
  Config.*            transfer.json, me.info, priv.key and reading files
  AES/RSA/Base64Wrapper.*, Cksum.*
server/
  server.py           The event loop and the request handlers
  protocol.py         Parsing and checking everything that arrives
  clients.py          Clients, incoming packets and saved files
  crypto.py           RSA and AES
  config.py, cksum.py
tests/
```
