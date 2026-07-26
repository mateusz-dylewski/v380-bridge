# v380-bridge — V380 Pro MQTT/TRS → przeglądarka / RTSP

Klient Pythona do podglądu kamer **V380 Pro** (w tym **tylko 4G** na koncie share), gdy oficjalna aplikacja jest jedyną „oficjalną” drogą, a klasyczny relay `:8800` nie działa.

Projekt loguje się na konto chmurowe, budzi kamerę przez **MQTT**, zestawia kanał **TRS**, wymienia klucze i odszyfrowuje **H.264**, a potem wystawia:

- lokalny **RTSP** (VLC / NVR / Home Assistant), albo
- podgląd w **przeglądarce** (HLS na `http://127.0.0.1:8765/`).

---

## Problem

Wiele kamer V380 Pro w trybie **4G-only** (platforma `20001` / `pver≥5`, udostępnione przez share) nie daje prostego lokalnego RTSP ani wygodnego podglądu poza aplikacją producenta. Klasyczna ścieżka cloud relay (`dispa…` → TCP `:8800`) dla takiej konfiguracji często **nie działa**. Trzeba ścieżki **MQTT wake → TRS forward → key exchange → LIVE_CTRL → media**.

## Co robi ten projekt

```
Konto (email/hasło)
  → login API + MQTT login (pver=3)
  → /v1/app/create (uuid kanału)
  → wake Curve25519 (MQTT, zaszyfrowane rk)
  → TRS forward + keyex + ability + LIVE_CTRL
  → odszyfrowane H.264
  → lokalny RTSP i/lub HLS w przeglądarce
```

Sekrety trzymaj **tylko w zmiennych środowiskowych** — nigdy w kodzie ani w commitach.

---

## Jak to ułatwia życie

- **Podgląd bez telefonu** — obraz w przeglądarce albo VLC, bez wpatrywania się w UI oficjalnej aplikacji.
- **Integracje** — lokalny RTSP da się później podpiąć pod NVR, Home Assistant, Frigate itp.
- **Telefon wolny** — sesja idzie z komputera; telefon nie musi trzymać otwartego podglądu.
- **Automatyzacja** — skrypty/CLI zamiast ręcznego tapania w apce; łatwiej o monitoring i nagrania.
- **Niezależność od appki** — gdy znasz ścieżkę MQTT/TRS, nie jesteś uzależniony od tego, czy apka akurat działa wygodnie na Twoim urządzeniu.

---

## Wymagania

- Python **3.10+**
- [ffmpeg](https://ffmpeg.org/) (dla `scripts/browser_live.py`)
- Pakiety z `requirements.txt`: `pycryptodome`, `paho-mqtt`, `PyNaCl`
- Kamera **online** w chmurze Macrovideo / V380
- Dane konta share: email, hasło, **Device ID**, **rk**, host MQTT (`mqsl`)

Opcjonalnie: VLC / ffplay do RTSP.

## Instalacja

```bash
cd v380-bridge
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Zmienne środowiskowe

Ustaw przed uruchomieniem (wartości przykładowe — **podstaw swoje**):

```bash
export V380_EMAIL='YOUR_EMAIL'
export V380_PASSWORD='YOUR_PASSWORD'
export V380_DID='YOUR_DEVICE_ID'
export V380_RK='YOUR_RK'
export V380_MQSL='YOUR_MQTT_HOST:8443'   # z listy urządzeń / API
export V380_PHONETOKEN='200'              # zalecane; apka zwykle używa 100
```

| Zmienna | Opis |
|---------|------|
| `V380_EMAIL` | Email / login konta share |
| `V380_PASSWORD` | Hasło konta (nie hasło „admin” kamery z LAN) |
| `V380_DID` | Device ID kamery |
| `V380_RK` | Klucz `rk` urządzenia (do wake) |
| `V380_MQSL` | Host:port logowania MQTT |
| `V380_PHONETOKEN` | Token sesji logowania (preferuj `200`) |
| `V380_BROWSER_PORT` | Port HTTP HLS (domyślnie `8765`) |

---

## Handoff z telefonem (ważne)

MQTT client id = dokładnie `UID{user_id}` — **ekskluzywny**. Telefon i ten klient **nie mogą** być jednocześnie podłączeni.

1. **Zamknij** aplikację V380 Pro na telefonie.
2. Uruchom klienta poniżej.
3. Po zakończeniu klient rozłącza MQTT — wtedy telefon może wrócić.

---

## Uruchomienie: RTSP

```bash
source .venv/bin/activate
# env jak wyżej

python -m v380_cloud \
  --source mqtt \
  --id "$V380_DID" \
  --email "$V380_EMAIL" \
  --password "$V380_PASSWORD" \
  --rk "$V380_RK" \
  --mqsl "$V380_MQSL" \
  --rtsp-port 8554
```

Albo:

```bash
python scripts/mqtt_live_rtsp.py --output rtsp --rtsp-port 8554
```

Podgląd:

```bash
ffplay -rtsp_transport tcp rtsp://127.0.0.1:8554/live
# VLC → Media → Open Network → rtsp://127.0.0.1:8554/live
```

Zapis surowego H.264:

```bash
python scripts/mqtt_live_rtsp.py --output video --save out_live.h264 --seconds 15
ffplay -f h264 out_live.h264
```

## Uruchomienie: przeglądarka (HLS)

```bash
source .venv/bin/activate
# env jak wyżej + zainstalowany ffmpeg

python scripts/browser_live.py
# otwórz http://127.0.0.1:8765/
```

Skrypt: MQTT → pipe Annex-B H.264 → ffmpeg HLS → prosty HTTP. Strona czeka na pojawienie się playlisty (`index.m3u8`), żeby uniknąć wczesnego `manifestLoadError`.

---

## Klasyczny cloud / LAN (gdy działa)

Dla kamer z działającym relay `:8800` (niekoniecznie 4G share MQTT):

```bash
python run.py \
  --id YOUR_DEVICE_ID \
  --user admin \
  --password YOUR_CAMERA_PASSWORD \
  --source cloud \
  --rtsp-port 8554
```

LAN:

```bash
python run.py --id YOUR_DEVICE_ID --user admin --password YOUR_CAMERA_PASSWORD \
  --source lan --ip 192.168.1.50
```

---

## Co jest potwierdzone (ścieżka MQTT)

- Login konta (`phonetoken=200`) → MQTT login **`pver=3`** → `/v1/app/create` (uuid) → wake Curve25519 → TRS forward → keyex (`pubkC`) → ability → **LIVE_CTRL**
- LIVE_CTRL (native): `{"up":{"quality":1,"video":1,"audio":1,"IDRreq":1}}`
- Media: CMD_MEDIA, AES-CBC z session key (nagłówek + `blockalign`; reszta może być plaintext) → Annex-B **H.264**
- Audio (typ ≈ AAC) — opcjonalne / nie w pełni wpięte w RTSP MQTT

## Ograniczenia (szczerze)

- **Jeden klient MQTT** na `UID{uid}` — zamknij apkę na czas sesji; po zakończeniu rozłącz klienta.
- **Audio** na ścieżce MQTT nie jest w pełni zmapowane do RTSP (wideo działa).
- **Wake 4G** zależy od zasięgu / stanu kamery w chmurze; czasem trzeba powtórzyć sesję.
- Używaj wyłącznie wobec kamer, do których masz **prawo dostępu**.

---

## Struktura

```
v380-bridge/
  run.py
  requirements.txt
  scripts/
    browser_live.py       # MQTT → HLS → przeglądarka
    mqtt_live_rtsp.py     # MQTT → RTSP / H.264
    test_wake_forward.py  # smoke: wake + keyex
    test_live_stream.py   # smoke: live frames
  v380_cloud/
    cli.py                # --source cloud|lan|mqtt
    mqtt_live.py          # sesja MQTT/TRS live
    iot_proto.py          # framing + decrypt mediów
    account.py / dispatch.py / crypto.py / client.py / rtsp_server.py
```

## Attribution

Protokół i kryptografia oparte m.in. na pracy społeczności ([V380Decoder](https://github.com/PyanSofyan/V380Decoder), [prsyahmi/v380](https://github.com/prsyahmi/v380), research dunderhay) oraz RE oficjalnego APK (ścieżka MQTT/TRS).
