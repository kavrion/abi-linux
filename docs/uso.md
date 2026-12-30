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

La suite de host suma **811 tests** con el default (`kernel-adapter` +
`user-runtime`): 50 de contrato Linux (incluidos los 2 de `seccomp::abi`) +
761 de adaptador (dispatcher, motor seccomp, `signal_frame`, `security_uapi`,
`linux_views`, `linux_entry`, `user_runtime` y tests movidos de servicios/fs/
net/gfx). Con `--no-default-features` quedan los **50 tests** del contrato
standalone. El manifiesto `abi-linux.toml` declara `contract_tests=50` y
`adapter_tests=761`.

El paquete se llama `abi-linux` y se importa como `abi_linux`. Depende de
`kavrion-abi` siempre; `kernel-core` y `kernel-services` son dependencias
opcionales que solo activa la feature `kernel-adapter` (default, que además
expone `pub use kernel_services`). Para consumidores de biblioteca/kernel se
declara con `default-features = false` y no enlaza servicios del kernel.
`dispatch/`, `signal_frame.rs`, `security_uapi/`, `linux_views/` y
`seccomp/engine.rs` solo se compilan con `kernel-adapter`; `user_runtime/` solo
con `user-runtime`; el resto del crate (errno, convert, structs, syscall, time,
personality, `seccomp::abi`, etc.) compila siempre sin features.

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
x86_64 (incluidos `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerval`,
`Itimerspec`, `SignalfdSiginfo`, `UtsName`, `SigEvent` y `SockaddrIn`),
reutilización de tipos neutrales, el motor seccomp, el codec `signal_frame`,
`security_uapi`, las vistas `linux_views`, la política de entrada Linux y los
syscalls/uAPI del adaptador kernel (`fs`, `process`, `net`, `io`/DRM/input/
console, `poll/epoll`, `select`, `time`, `sysvipc`, `signal`, `inotify`, `xattr`,
`futex`, `misc`, etc.) y los hooks de `install_kernel_hooks()`.

## Workspace

Este repositorio forma parte del workspace del kernel Kavrion. `abi-linux` es
una capa opcional: `kavrion-abi` y `abi-native` no dependen de ella.
`repos/kernel` la declara como dependencia opcional y solo la activa con la
feature `abi-linux` (el `xtask uefi` y el perfil Arch-compat compilan con
`--features uefi,abi-linux`); el build por defecto es native-only y `cargo tree
-p kernel` no la incluye. `kernel-user` ya no depende de `abi-linux`: es
userland nativo KNA-1 sobre `kavrion-abi`; el runtime Linux se movió a
`abi_linux::user_runtime` (feature `user-runtime`). El repo incluye
`abi-linux.toml` y `PKGBUILD` (`kavrion-abi-linux`) para el paquete instalable.
Validación local vigente del workspace (2026-12-29): 3067 tests passed / 0
failed / 1 ignored, `fmt`/clippy host, bare-metal y UEFI OK, builds native-only
y UEFI release OK, `cargo tree` default sin `abi-linux` y
`repos/packaging/tests/run.sh` OK; sin QEMU/libvirt/E2E/ISO/`xtask image`/
`mkxiso`/`xpm`/`xpkg`/`xpm-aur`. Clona el workspace completo para compilar.
