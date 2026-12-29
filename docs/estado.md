# abi-linux — estado y pendientes

## Estado actual (Fase 2/3, corte 2026-12-29)

El refactor ABI separó el kernel en `repos/services` (servicios neutrales) y
`repos/abi-linux` (contrato Linux + motor seccomp + codec de frame + adaptador
kernel Linux).

- Paquete `abi-linux` (import `abi_linux`) en `repos/abi-linux`.
  - Sin features depende solo de `kavrion-abi`, es `no_std` fuera de tests y
    aplica `forbid(unsafe_code)` fuera de tests.
  - La feature `kernel-adapter` (default para tests/kernel) activa
    `kernel-core` y `kernel-services` (con `pub use kernel_services`) y compila
    `dispatch/`, `signal_frame.rs` y `seccomp::engine`. Para userland se usa
    `default-features = false`.
- Contrato Linux: `caps`, `errno`, flags Linux-only, `identity` con
  `SYSNAME="Linux"`, `mount`, `quota`, `seccomp` (`abi` siempre; `engine`,
  `tests` con `kernel-adapter`), `signal`, `signal_frame` (con
  `kernel-adapter`), `socket`, `statfs`, `structs`, `syscall` (`MAX_NR=466`),
  `time`, `types`, `convert` y `personality`.
- Identidad de tipos: `structs.rs` reexporta de `kavrion_abi` `Timespec`,
  `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerval`, `Itimerspec`; los
  layouts Linux `SignalfdSiginfo`, `UtsName`, `SigEvent` y `SockaddrIn` se
  movieron desde `kavrion-abi` a `structs.rs`. `time.rs`, `socket.rs` y
  `types.rs` reexportan/aliasan las constantes y escalares neutrales (`CLOCK_*`,
  `USEC_PER_SEC`, `NSEC_PER_SEC_U64`, `PeerCredentials`/`Ucred`). Los layouts
  Linux-only (`Stat`, `OpenHow`, `Statfs`, `CloneArgs`, `EpollEvent`, dirents,
  etc.) permanecen locales.
- Adaptador kernel `dispatch/`: el antiguo `kernel/src/syscall` movido a
  `abi-linux/src/dispatch/` (62 archivos). Usa las APIs neutrales de
  `kernel-services`: `user_mem` (con wrapper `dispatch/user.rs` que devuelve
  `Errno`), `console_io`, `timer`/`timer::posix`, `poll_support`, `select`,
  `sysvipc`, `process::{limits,prctl,priority}`, `init`, result encoder y
  `process::policy`. `install_kernel_hooks()` registra result encoder, hooks de
  política seccomp, `waitid`/`wait4`, signal-wait, signalfd, inotify y
  signal-frame. `dispatch/signal.rs` traduce señales/flags
  (`service_signal`/`linux_signal`, `translate_sa_flags*`), reconstruye
  `sigaction` en `oldact` y usa booleanos en `signalfd4` y timers POSIX;
  `dispatch/process.rs` serializa `siginfo_t` de `waitid` y wait status de
  `wait4`; `dispatch/inotify.rs` traduce `IN_*` ↔ `NotifyMask` y serializa
  `struct inotify_event`; `dispatch/time.rs` traduce `abi_linux::time::tfd::*`;
  `dispatch/net.rs` convierte `NetSocket::take_error()` a errno positivo en
  `SO_ERROR`.
- Suite de host: **404 tests** con `kernel-adapter` (49 de contrato + 336 de
  dispatcher + 9 del motor seccomp + 10 de `signal_frame`; los 2 de
  `seccomp::abi` están dentro de los 49) y **49 tests** con
  `--no-default-features`, todos en `#[cfg(test)] mod tests` dentro de `src/`.

## Relación con el kernel y con `kavrion-abi`

- `repos/abi-native` es la personalidad nativa y no depende de `abi-linux`.
- `repos/kernel/src/abi.rs` registra `NativePersonality` siempre y
  `LinuxPersonality` solo con `#[cfg(feature = "abi-linux")]`; despacha según el
  `AbiId` de la tarea. El build por defecto de `kernel` es native-only
  (`default = ["abi-native"]`) y no incluye `abi-linux`; el perfil Arch-compat
  activa la feature `abi-linux` y fija PID 1 a `AbiId::LINUX`. Sin la feature,
  `src/native.rs` ejecuta el init nativo KNA-1 de línea.
- `repos/services` (`kernel-services`, 779 tests) concentra los servicios
  neutrales (`process`, `fd`, `vfs`, `net`, `console`, `console_io`, `timer`,
  `poll_support`, `select`, `sysvipc`, `drm`, `input`, `page_cache`, `pci`,
  `init`, etc.) sin conocer `Errno` ni `abi-linux`; expone hooks/codecs y
  `CURRENT_ABI`, y la feature `test-support` para helpers de prueba. El default
  de tareas en `kernel-services` es `AbiId::NATIVE`.
- `repos/kernel/src/init.rs` llama a `abi_linux::dispatch::install_kernel_hooks()`
  en el bloque `#[cfg(feature = "abi-linux")]`, junto con
  `set_result_encoder(crate::abi::encode_result)` y
  `set_proc_ostype(abi_linux::identity::SYSNAME)`.
- `kernel-user` declara `abi-linux` con `default-features = false` (solo
  contrato; `cargo tree -p kernel-user` no incluye `kernel-services`).
- El repo incluye el manifiesto `abi-linux.toml` (schema 1, id `linux`,
  `default=false`, feature `kernel-adapter`, runtime
  arch/systemd/hyprland/xpm; su bloque `conformance` aún no refleja los 404/49
  tests actuales y queda pendiente de sincronizar) y el `PKGBUILD` de
  `kavrion-abi-linux`
  (provides `abi-linux`, depends `kavrion-kernel`, instala
  `/usr/lib/kavrion/abis/abi-linux/manifest.toml`).

## Compatibilidad objetivo

La capa mantiene la ABI Linux x86_64 que consume el perfil Arch-compat:
`glibc`/busybox/bash, systemd 263, NetworkManager/DHCP, Wayland genérico con
Mesa, Hyprland/Quickshell como prueba de escritorio opcional, y las herramientas
de paquetería `xpm`/`xpkg`. La compatibilidad se valida con los tests de host de
este crate y los smokes/E2E del workspace; no hay código de compositor en el
kernel.

## Deuda y límites conocidos

- **Soporte de pruebas**: los tests del dispatcher activan la feature
  `test-support` de `kernel-services` (dev-dependency con `features =
  ["test-support"]`, `pub use kernel_services`) para exponer
  `process::test_support`, `vfs::TEST_LOCK` y demás helpers sin afectar al build
  de librería ni al modo `no_std` de producción.
- **Codecs de wire de protocolo:** `kernel-net` mantiene `linux_errno` para
  respuestas rtnetlink (`repos/net/src/netlink/route/wire.rs`) y `kernel-fs`
  mantiene `wire_error`/`map_wire_error` para `Rlerror` de 9P2000.L
  (`repos/fs/src/ninep/proto.rs`). Son codecs de protocolo, no deuda de frames
  ABI de userspace; se documentan en sus crates.
- **Deuda restante honesta:** siguen siendo superficies de servicio/protocolo
  `/proc`, `/sys`, cgroup2 y sus backends en `kernel-fs`/servicios; netlink y
  `net/netlink_socket`; DRM/input/console termios e ioctls UAPI; structs
  POSIX/Linux compartidos (`Termios`, `WinSize`, `Timeval`, `Itimerval`,
  `Itimerspec`, `Rlimit`) en `kavrion-abi`; y loader ELF/auxv/platform Linux en
  servicios. Los servidores KNA-1 nativos completos (VM/IPC/FS por handles), el
  userland ring3 nativo, ARM/aarch64 y microkernel son el siguiente gran bloque.
- `Errno::from_i32` solo reconoce el subconjunto usado por el kernel; el resto
  devuelve `None`.
- `From<Errno> for KvError` no es biyectivo: las variantes Linux-específicas no
  usadas en la ida y vuelta caen a `KvError::Io`, y `Corrupted` comparte
  `EIO` con `Io`.
- Faltan estructuras Linux que aún no modela el crate: `Rusage`, `SigAction` y
  `SigSet` (`OPENAT2`, `OpenHow`, `Itimerval` y los flags `RESOLVE_*` ya están
  en `dispatch/fs_extra`).
- La conformidad automática contra headers de Linux sigue pendiente; hoy se usan
  valores canónicos y layouts comprobados en los tests de host.
- `repos/kernel/src/abi.rs` ya apunta a `abi_linux::dispatch::dispatch` (la
  fuente de verdad del dispatcher Linux es `abi-linux/src/dispatch/`), y
  `dispatch_current` enruta con match directo por `AbiId`.
- La firma del adaptador (`signed=false` en el manifiesto), la sincronización
  del bloque `conformance` del manifiesto con 404/49 y la activación modular
  completa por perfiles quedan pendientes.

## Próximos pasos

1. **Fase 1 (completada)**: capa Linux separada, contrato movido, `convert`,
   `personality` y tipos neutrales compartidos.
2. **Fase 2 (completada)**: dispatcher movido a `abi-linux/src/dispatch/` como
   adaptador fino sobre `kernel-services`, con feature `kernel-adapter`
   desactivable para userland; se movieron aquí seccomp (motor) y el codec de
   frame de señal, y se instalan los hooks ABI neutrales con
   `install_kernel_hooks()`; `kernel-user` usa `default-features = false`.
3. **Fase 3**: completar los tipos/constantes Linux pendientes (`Rusage`,
   `SigAction`, `SigSet`) y la deuda de superficies de servicio/protocolo
   (`/proc`, `/sys`, cgroup2, netlink, DRM/input/console, loader ELF/auxv, y
   codecs wire 9P/netlink que son de protocolo).
4. **Fase 4 (paquete base presente)**: manifiesto `abi-linux.toml` y `PKGBUILD`
   de `kavrion-abi-linux` existentes; el perfil Arch-compat activa la feature
   `abi-linux` y el default native-only no la enlaza. Quedan la firma del
   adaptador, sincronizar el manifiesto y la activación modular completa.

Véase [`tecnica.md`](tecnica.md) §7 y [`docs/README.md`](README.md) § Límites,
deuda y próximos pasos.
