# abi-linux

`repos/abi-linux` aloja el crate opcional `abi-linux` (import `abi_linux`): la
personalidad **Linux x86_64** y la capa de traducción de Kavrion.

El crate separa dos piezas:

- **Contrato Linux**: `errno`, números de syscall, flags Linux-only,
  estructuras `repr(C)`, capabilities, señales, sockets, `statfs`, cuotas e
  identidad `SYSNAME="Linux"`. Reexporta los tipos neutrales de `kavrion-abi`
  (`Timespec`, `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerval`,
  `Itimerspec`, `PeerCredentials`/`Ucred`, `CLOCK_*`, etc.) y mantiene los
  layouts propios de Linux (`SignalfdSiginfo`, `UtsName`, `SigEvent`,
  `SockaddrIn`, `Stat`, `OpenHow`, `Statfs`, `CloneArgs`, `EpollEvent`,
  dirents...); `SignalfdSiginfo`, `UtsName`, `SigEvent` y `SockaddrIn` se
  movieron desde `kavrion-abi` a `src/structs.rs`. Incluye `convert` y
  `personality`.
- **Adaptador kernel Linux**: `src/dispatch/` (62 archivos), el antiguo
  `syscall/` del kernel, con los handlers de syscalls Linux sobre
  `kernel-services` (`process`, `fd`, `vfs`, `net`, `console_io`, `timer`,
  `poll_support`, `select`, `sysvipc`, `init`...). Viven aquí los wrappers
  finos que traducen `KernelError` a `-errno`, el motor seccomp
  (`src/seccomp/{mod,abi,engine,tests}.rs`) y el codec Linux del frame de señal
  (`src/signal_frame.rs`, `rt_sigframe`/`siginfo_t`/`ucontext_t`/`sigreturn`).
  `dispatch::install_kernel_hooks()` registra result encoder, hooks de política
  seccomp, `waitid`/`wait4`, signal-wait, signalfd, inotify y signal-frame en
  `kernel-services`.

La feature `kernel-adapter` está activa por defecto y es la que aporta
`kernel-services`/`kernel-core` al crate (con `pub use kernel_services`) y
compila `dispatch/`, `signal_frame.rs` y el motor seccomp; el contrato
`seccomp::abi` compila siempre. Para userland (p. ej. `kernel-user`) se usa
`default-features = false`: solo queda el contrato Linux sobre `kavrion-abi`,
sin `std` ni `unsafe` (`forbid` fuera de tests). El crate es opcional en la
composición del kernel: `repos/kernel` declara `abi-linux` como dependencia
opcional y solo la activa con la feature `abi-linux` (perfil Arch-compat); el
build por defecto es native-only y no la enlaza. `kernel-user` usa
`default-features = false` y solo encadena `abi-linux -> kavrion-abi`.
El repo incluye el manifiesto instalable `abi-linux.toml` (schema 1,
`default = false`, feature `kernel-adapter`, runtime arch/systemd/hyprland/xpm y
conformance) y el `PKGBUILD` de `kavrion-abi-linux` (provides `abi-linux`,
depends `kavrion-kernel`, instala
`/usr/lib/kavrion/abis/abi-linux/manifest.toml`).

Suite de host: **404 tests** con `kernel-adapter` (49 de contrato + 355 de
dispatcher/seccomp/signal_frame/hooks) y **49 tests** con
`--no-default-features`. El crate usa `kernel-services` como dev-dependency
con la feature `test-support` para exponer sus helpers de prueba.

| Documento | Contenido |
|---|---|
| [docs/contrato.md](docs/contrato.md) | Propósito, tabla de módulos, reglas y relación con `kavrion-abi`. |
| [docs/estado.md](docs/estado.md) | Estado del refactor, composición del kernel, límites y deuda. |
| [docs/uso.md](docs/uso.md) | Build, verificación y dependencia del workspace. |
| [docs/licencia.md](docs/licencia.md) | Licencia doble y referencias. |
| [docs/tecnica.md](docs/tecnica.md) | Decisiones de diseño, traducción, personalidad, cobertura y fases. |
| [docs/estructura.md](docs/estructura.md) | Árbol de `src/`, responsabilidades, mapa de módulos y límites. |

Índice completo: [docs/README.md](docs/README.md).

Licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor; ver
[LICENSE](LICENSE), [LICENSE-GPL-3.0](LICENSE-GPL-3.0) y
[COMMERCIAL.md](COMMERCIAL.md).
