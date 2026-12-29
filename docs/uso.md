# abi-linux — uso y verificación

## Build y tests

Desde la raíz del workspace del kernel Kavrion:

```bash
source scripts/env.sh
cargo fmt -p abi-linux
cargo test -p abi-linux --offline -- --test-threads=1
cargo check -p abi-linux --offline
cargo check -p abi-linux --no-default-features --offline
```

La suite de host suma **404 tests** con la feature `kernel-adapter` (por
defecto): 49 tests de contrato Linux (incluidos los 2 de `seccomp::abi`), 336
del dispatcher, 9 del motor seccomp y 10 de `signal_frame`. Con
`--no-default-features` quedan los **49 tests** del contrato standalone.

El paquete se llama `abi-linux` y se importa como `abi_linux`. Depende de
`kavrion-abi` siempre; `kernel-core` y `kernel-services` son dependencias
opcionales que solo activa la feature `kernel-adapter` (default, que además
expone `pub use kernel_services`). Para userland se declara con
`default-features = false` y no enlaza servicios del kernel. `dispatch/`,
`signal_frame.rs` y `seccomp/engine.rs` solo se compilan con `kernel-adapter`;
el resto del crate (errno, convert, structs, syscall, time, personality,
`seccomp::abi`, etc.) compila siempre sin features.

Las pruebas del dispatcher activan la feature `test-support` de `kernel-services`
como dev-dependency (`features = ["test-support"]`) para exponer sus helpers de
prueba (`process::test_support`, `vfs::TEST_LOCK`, etc.) sin modificar el build
normal de `kernel-services`.

## Verificación

La matriz completa está en [`docs/README.md`](README.md) § Tests y
verificación. El crate no tiene binario bare-metal propio: los smokes
ejercitan la personalidad Linux a través de `kernel` y del userland
Arch-compat.

Los tests de host validan valores de `errno`, conversión ida/vuelta con
`KvError`, descriptor y enrutado de `LinuxPersonality`, constantes de
capabilities/syscalls/señales, flags, layouts `repr(C)` de estructuras Linux
x86_64 (incluidos los movidos `SignalfdSiginfo`, `UtsName`, `SigEvent` y
`SockaddrIn`), reutilización de tipos neutrales, el motor seccomp y el codec
`signal_frame`, además de los syscalls del adaptador kernel (`fs`, `process`,
`net`, `poll/epoll`, `select`, `time`, `sysvipc`, `signal`, `inotify`, `xattr`,
`futex`, `misc`, etc.) y los hooks de `install_kernel_hooks()`.

## Workspace

Este repositorio forma parte del workspace del kernel Kavrion. `abi-linux` es
una capa opcional: `kavrion-abi` y `abi-native` no dependen de ella.
`repos/kernel` la declara como dependencia opcional y solo la activa con la
feature `abi-linux` (el `xtask uefi` y el perfil Arch-compat compilan con
`--features uefi,abi-linux`); el build por defecto es native-only y `cargo tree
-p kernel` no la incluye. `kernel-user` la declara con
`default-features = false` y solo enlaza `kavrion-abi`. El repo incluye
`abi-linux.toml` y `PKGBUILD` (`kavrion-abi-linux`) para el paquete instalable.
Clona el workspace completo para compilar.
