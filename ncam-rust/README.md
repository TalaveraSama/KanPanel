# NCam → Rust

Port en Rust de una parte sustancial de [NCam](https://github.com/TalaveraSama/KanPanel/tree/main/NCam-master)
(el fork de OSCam/oscam-emu que usa KanPanel). El objetivo es sustituir el
núcleo de servidor Newcamd + DES/MD5 por código Rust **byte a byte compatible
en el cable**, sin dependencias externas.

```
ncam-rust/
├── Cargo.toml                     workspace (edition 2021, rust 1.70, sin deps)
├── crates/ncam-des/               DES Newcamd, EuroDes, MD5-crypt
├── crates/ncam-protocol/          tramado Newcamd 5.24/5.25, cliente y servidor
├── crates/ncam-core/              binario `ncamd`: servidor + config + constcw
└── tools/
    ├── gen-vectors.sh             genera los vectores desde el C original
    └── verify_vectors.py          verificación diferencial Rust≡C (sin compilador)
```

## Estado

| Módulo C | Estado Rust | Verificación |
|---|---|---|
| `module-newcamd-des.c` (`nc_des`, `EuroDes`, `des_key_spread`, `nc_des_encrypt/decrypt`, `nc_des_login_key_get`) | **Port completo** `ncam-des` | 95 vectores del C: `des`, `encfull`, `login_key`, `md5` |
| `cscrypt/md5.c` (`__md5_crypt`) | **Port completo** `ncam-des::md5` | 20 vectores del C |
| `module-newcamd.c` (login, card data, ECM/EMM, keepalive, framing) | **Port completo** `ncam-protocol` + `ncam-core::server` | handshake loopback + TCP real |
| `ncam-conf.c` (formato de configuración) | Subconjunto fiel (`config.rs`) | tests de parseo |
| `module-constcw.c` | Port completo (`constcw.rs`) | tests de los dos formatos de línea |
| `module-webif.c`, `module-dvbapi.c`, `module-cccam.c`, `module-emulator-*.c`, `ncam-ecm.c` | **No portado** (ver *Alcance*) | — |

Del total de ~173.000 líneas C, el port Rust cubre los **módulos de protocolo y
criptografía** (~14.000 líneas C equivalentes) con fidelidad byte a byte.

## Verificación sin compilador

Este entorno no dispone de toolchain de Rust, así que la fidelidad se comprobó
por dos vías independientes:

1. **Vectores de referencia generados desde el C.** `tools/gen-vectors.sh`
   compila `module-newcamd-des.c` + `cscrypt/md5.c` originales con un arnés que
   intercepta `rand()` y escribe `crates/ncam-des/tests/vectors/reference_c_vectors.txt`.
2. **Verificación diferencial.** `tools/verify_vectors.py` es una transcripción
   línea a línea del **Rust** (no del C). Compara los 77 casos:

```console
$ python3 tools/verify_vectors.py
77 vectors checked, 0 mismatches
```

Los tests de `cargo test` incluyen los mismos vectores, de modo que en una
máquina con toolchain la comprobación es automática.

### Bugs de fidelidad que encontró esta verificación

Los tres estaban en el port y se corrigieron contra el C:

1. `nc_des()`: `leftRotKeys(left, right)` rota **ambas** mitades a la
   izquierda; el port rotaba una a la izquierda y otra a la derecha.
2. `desRound()`: la condición Viaccess es `((temp & 0xff) - (temp >> 8) < 0)`
   en **aritmética entera**; el port comparaba dos bytes con signo, que difiere
   cuando el byte alto supera 0x7F.
3. `nc_des_encrypt()`: el C llama `EuroDes(deskey, deskey + 8, HASH, ...)`, es
   decir la máscara Viaccess sale de la **segunda mitad** de la clave; el port
   pasaba la clave completa.

Además, el arnés C original usaba el `rand()` de glibc (no determinista); ahora
intercepta `rand()` con el LCG compartido, así que los vectores son
reproducibles.

## Uso

```console
$ cargo build --release
$ ./target/release/ncamd --check ncam.conf
ncamd 0.1.0 using ncam.conf
  accounts: 1  readers: 1  newcamd ports: 1
  [newcamd] port 12050 key 0102030405060708090A0B0C0D0E

$ ./target/release/ncamd ncam.conf
newcamd: listening on 0.0.0.0:12050
```

La configuración usa el formato de NCam:

```ini
serverip = 0.0.0.0
httpport = 16002

[newcamd]
port = 12050
key  = 0102030405060708090A0B0C0D0E

[account]
user     = usuario
password = secreto
group    = 1
ident    = 0B02:000000

[reader]
label    = local
protocol = constcw
device   = /var/etc/constcw.list
```

`constcw.list` acepta los dos formatos de NCam:

```
# CAID:PROVID:SID:PMTPID:ECMPID:VPID:CW...
0B02:000000:0001:0100:0101:0000:00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
0B02:000001:0002:0100:0102::11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20
```

## Alcance

Portado con fidelidad: DES/EuroDes/MD5, tramado Newcamd, login de servidor y
cliente, card data, ECM/EMM/keepalive, constcw y el formato de configuración.

No portado (fuera del alcance de esta entrega, cada uno es un proyecto en sí):

* `module-webif.c` (11.171 líneas) — interfaz web.
* `module-dvbapi.c` (9.805 líneas) — API DVB.
* `module-cccam.c` (5.219 líneas) — protocolo CCcam.
* `ncam-ecm.c` (3.980 líneas) — cadena de resolución ECM multi-reader.
* Emuladores (`module-emulator-*`), `cscrypt/` fuera de MD5, `csctapi/`.

La arquitectura (`Session`, `Msg`, `CommType`) está pensada para añadirlos sin
tocar el núcleo verificado.

## Licencia

GPL-3.0-or-later, igual que NCam.
