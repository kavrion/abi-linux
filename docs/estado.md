# abi-linux — estado y pendientes

## Estado actual (Fase 2/3, corte 2026-12-29)

El refactor ABI separó el kernel en `repos/services` (servicios neutrales) y
`repos/abi-linux` (contrato Linux + motor seccomp + codec de frame +
`security_uapi` + vistas `linux_views` + runtime `user_runtime` + adaptador
kernel Linux).

- Paquete `abi-linux` (import `abi_linux`) en `repos/abi-linux`.
  - Sin features depende solo de `kavrion-abi`, es `no_std` fuera de tests y
    aplica `forbid(unsafe_code)` fuera de tests.
  - La feature `kernel-adapter` (default para tests/kernel) activa
    `kernel-core` y `kernel-services` (con `pub use kernel_services`) y compila
    `dispatch/`, `signal_frame.rs`, `security_uapi/`, `linux_views/` y
    `seccomp::engine`. La feature `user-runtime` (default) activa
    `user_runtime/`. `default-features = false` deja solo el contrato.
- Contrato Linux: `caps`, `errno`, flags Linux-only, `identity` con
  `SYSNAME="Linux"`, `mount`, `quota`, `seccomp` (`abi` siempre; `engine`,
  `tests` con `kernel-adapter`), `signal`, `signal_frame` (con
  `kernel-adapter`), `socket`, `statfs`, `structs`, `syscall` (`MAX_NR=466`),
  `time`, `types`, `convert` y `personality`.
- Identidad de tipos: `structs.rs` solo reexporta `Timespec` de `kavrion_abi` y
  define localmente todos los layouts POSIX/Linux de tiempo, terminal, límites
  y señales: `Timeval`, `Itimerval`, `Itimerspec`, `Termios`, `WinSize`,
  `Rlimit`, `SignalfdSiginfo`, `UtsName`, `SigEvent` y `SockaddrIn`, además de
  `Stat`, `OpenHow`, `Statfs`, `CloneArgs`, `EpollEvent`, dirents, etc.
  `time.rs`, `socket.rs` y `types.rs` reexportan/aliasan las constantes y
  escalares neutrales (`CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC_U64`,
  `PeerCredentials`/`Ucred`).
- Adaptador kernel `dispatch/`: el antiguo `kernel/src/syscall` movido a
  `abi-linux/src/dispatch/` (más de 130 archivos `.rs`), con toda la uAPI Linux
  extraída de `services`/`fs`/`net`/`gfx`/`drivers`: red
  (`dispatch/net/{sockopt_uapi.rs,cmsg.rs,unix_addr.rs,netlink_uapi.rs,
  netlink/{wire,generic,uevent,route/**}}` y `linux_errno`), input/DRM
  (`dispatch/io/{input.rs,input/{hid,firmware,tests}.rs,drm/{uapi.rs,
  ioctl_numbers.rs,convert.rs,gem,kms,props,atomic,syncobj,wire,user}.rs}`),
  proceso/exec (`dispatch/process/{rlimit.rs,exec/{linux_elf.rs,auxv.rs,
  mod.rs}}.rs`, `exec_format.rs`), montajes (`dispatch/fs/{mount.rs,
  mount_api.rs}` y `dispatch/mount_api.rs`), consola/termios/ioctls
  (`dispatch/io/console.rs`), poll/select (`dispatch/{poll.rs,select.rs}` con
  límite 1024 y rutas especiales), SysV IPC (`dispatch/sysvipc/{uapi,message,
  semaphore}.rs`), klog (`linux_views/kmsg.rs`) y time/rlimit. Usa las APIs
  neutrales de `kernel-services`: `user_mem` (wrapper `dispatch/user.rs` que
  devuelve `Errno`), `console_io`, `timer`/`timer::posix`, `poll_support`,
  `select`, `sysvipc`, `process::{limits,prctl,priority}`, `init`, result
  encoder y `process::policy`. `install_kernel_hooks()` registra result encoder,
  hooks de política seccomp, exec-formato, `security_uapi`, `waitid`/`wait4`,
  signal-wait, signalfd, inotify, poll/select, SysV IPC y signal-frame.
  `linux_views::install()` instala `/proc`, `/sys`, cgroup2, `/dev`, `/dev/pts`
  y `/dev/kmsg` en los contenedores neutrales de `kernel-fs`.
  `dispatch/signal.rs` traduce señales/flags (`service_signal`/`linux_signal`,
  `translate_sa_flags*`), reconstruye `sigaction` en `oldact` y usa booleanos
  en `signalfd4` y timers POSIX; `dispatch/process.rs` serializa `siginfo_t` de
  `waitid` y wait status de `wait4`; `dispatch/inotify.rs` traduce `IN_*` ↔
  `NotifyMask`; `dispatch/net.rs` convierte `NetSocket::take_error()` a errno
  positivo en `SO_ERROR`.
- Política de entrada/memoria Linux: `linux_entry.rs` instala el layout x86_64
  (`rax`/`rdi,rsi,rdx,r10,r8,r9`/`rax`), `LINUX_FMASK=0x257fd5`,
  `LINUX_ENTRY_LAYOUT`, el hook `int 0x80` (argumentos
  `rbx`/`rcx`/`rdx`/`rsi`/`rdi`/`rbp`) y la política W^X `AllowUser` en
  `kernel-core`; el perfil nativo usa el layout neutral y W^X estricta. El
  default de librería de `kernel-core` sigue `AllowUser` por compatibilidad de
  tests de servicios (documentado).
- Runtime Linux opcional: `user_runtime/{rt,io,init}.rs` bajo la feature
  `user-runtime` (default). `repos/user` (`kernel-user`) es ahora userland
  nativo KNA-1 sobre `kavrion-abi`; `kernel-user` tiene 22 tests y no depende
  de `abi-linux`.
- Suite de host: **773 tests** con el default (`kernel-adapter` +
  `user-runtime`) = 50 de contrato + 723 de adaptador, incluidos `linux_entry`,
  `user_runtime`, `security_uapi`, `linux_views` y los tests movidos de
  servicios/fs/net/gfx; **50 tests** con `--no-default-features`, todos en
  `#[cfg(test)] mod tests` dentro de `src/`. El manifiesto `abi-linux.toml`
  declara `contract_tests=50`, `adapter_tests=723`; `signed=false` queda
  pendiente de la firma del propietario.

## Relación con el kernel y con `kavrion-abi`

- `repos/abi-native` es la personalidad nativa y no depende de `abi-linux`.
- `repos/kernel/src/abi.rs` registra `NativePersonality` siempre y
  `LinuxPersonality` solo con `#[cfg(feature = "abi-linux")]`; despacha según el
  `AbiId` de la tarea. El build por defecto de `kernel` es native-only
  (`default = ["abi-native"]`) y no incluye `abi-linux`; el perfil Arch-compat
  activa la feature `abi-linux` y fija PID 1 a `AbiId::LINUX`. Sin la feature,
  `repos/kernel/src/native.rs` ejecuta el init nativo KNA-1 de línea.
- `repos/services` (`kernel-services`, 705 tests) concentra los servicios
  neutrales (`process`, `fd`, `vfs`, `net`, `console`, `console_io`, `timer`,
  `poll_support`, `select`, `sysvipc`, `drm`, `input`, `page_cache`, `pci`,
  `init`, etc.) sin conocer `Errno` ni `abi-linux`; expone hooks/codecs/APIs
  neutrales y `CURRENT_ABI`, y la feature `test-support` para helpers de
  prueba. El default de tareas en `kernel-services` es `AbiId::NATIVE`.
- `repos/kernel/src/init.rs` llama a `abi_linux::linux_entry::install()`, a
  `abi_linux::dispatch::install_kernel_hooks()` y a
  `abi_linux::linux_views::install()` en el bloque
  `#[cfg(feature = "abi-linux")]` antes de montar el VFS y sondear drivers,
  junto con `set_result_encoder(crate::abi::encode_result)`; las vistas Linux
  de `/proc`, `/sys`, cgroup2, `/dev`, `/dev/pts` y `/dev/kmsg` quedan
  registradas mediante hooks en los contenedores neutrales de `kernel-fs`.
- `repos/user` (`kernel-user`, 22 tests) es userland nativo KNA-1 mínimo sobre
  `kavrion-abi`; su antiguo runtime Linux se movió a
  `abi_linux::user_runtime` (feature `user-runtime`).
- El repo incluye el manifiesto `abi-linux.toml` (schema 1, id `linux`,
  `default=false`, features `kernel-adapter` y `user-runtime`, runtime
  arch/systemd/hyprland/xpm, `contract_tests=50`, `adapter_tests=723`;
  `signed=false` queda pendiente de firma del propietario) y el `PKGBUILD` de
  `kavrion-abi-linux` (provides `abi-linux`, depends `kavrion-kernel`, instala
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
- **Codecs de wire de protocolo:** la uAPI y el codec rtnetlink (`linux_errno`)
  viven en `repos/abi-linux/src/dispatch/net/netlink_uapi.rs` y
  `repos/abi-linux/src/dispatch/net/netlink/route/wire.rs`; el inventario
  neutral y su API pública quedan en `repos/net/src/netlink/route.rs`
  (`kernel_net::network` y `network/convert.rs` traducen). `kernel-fs` mantiene
  `wire_error`/`map_wire_error` para `Rlerror` de 9P2000.L en
  `repos/fs/src/ninep/proto.rs`. Son codecs de protocolo/fallbacks, no deuda de
  frames ABI de userspace; se documentan en sus crates.
- **Deuda restante honesta:** `abi-linux.toml` `signed=false` (sin clave del
  propietario en el workspace); faltan `Rusage`, `SigAction` y `SigSet` en
  `structs.rs`; `repos/fs/src/sysfs/fallback.rs` y
  `repos/fs/src/devfs/catalog.rs` conservan fallback mínimo neutral para tests
  nativos (los tests de vistas Linux, 130+, ya están en `abi-linux`);
  `repos/services/src/fd/mount.rs` y comentarios residuales;
  `repos/tests/userland/compositor.rs` usa constantes DRM antiguas (fuera de
  workspace tests); el wrapper `dynamic::plan_main(&Elf64Header)`/`ElfError` de
  `repos/services/src/dynamic/mod.rs` lo usa `dispatch/mm.rs`; default
  `AllowUser` en `repos/core/src/policy.rs` (nativo instala `Strict`);
  reloj/timers KNA con polling/yield. Los servicios/servidores KNA-1
  nativos completos (`TASK_SPAWN`, transferencia de handles IPC, VM shared/
  reserve/guard/parcial, timers wait-queue), el userland ring3 nativo,
  ARM/aarch64 y microkernel son el siguiente gran bloque.
- `Errno::from_i32` solo reconoce el subconjunto usado por el kernel; el resto
  devuelve `None`.
- `From<Errno> for KvError` no es biyectivo: las variantes Linux-específicas no
  usadas en la ida y vuelta caen a `KvError::Io`, y `Corrupted` comparte
  `EIO` con `Io`.
- Faltan estructuras Linux que aún no modela el crate: `Rusage`, `SigAction` y
  `SigSet` (`OPENAT2`, `OpenHow`, `Itimerval` y los flags `RESOLVE_*` ya están
  en `dispatch/fs_extra`; `Timeval`, `Rlimit`, `Termios`, `WinSize` y el resto
  de layouts están en `structs.rs`).
- La conformidad automática contra headers de Linux sigue pendiente; hoy se usan
  valores canónicos y layouts comprobados en los tests de host.
- `repos/kernel/src/abi.rs` ya apunta a `abi_linux::dispatch::dispatch` (la
  fuente de verdad del dispatcher Linux es `abi-linux/src/dispatch/`), y
  `dispatch_current` enruta con match directo por `AbiId`.
- La firma del adaptador (`signed=false` en el manifiesto) y la activación
  modular completa por perfiles quedan pendientes; el bloque `conformance` del
  manifiesto está sincronizado en 50/723 (773 tests con adaptador).

## Próximos pasos

1. **Fase 1 (completada)**: capa Linux separada, contrato movido, `convert`,
   `personality` y tipos neutrales compartidos.
2. **Fase 2 (completada)**: dispatcher movido a `abi-linux/src/dispatch/` como
   adaptador fino sobre `kernel-services`, con feature `kernel-adapter`
   desactivable para userland; se movieron aquí seccomp (motor), frame de
   señal, `security_uapi/`, `linux_views/`, `user_runtime/` y toda la uAPI
   Linux extraída de servicios/fs/net/gfx/drivers, y se instalan hooks/vistas
   con `install_kernel_hooks()`/`linux_views::install()`; `repos/user` es
   userland nativo KNA-1 sobre `kavrion-abi`.
3. **Fase 3**: completar los tipos/constantes Linux pendientes (`Rusage`,
   `SigAction`, `SigSet`) y la deuda residual de fallbacks
   (`repos/fs/src/sysfs/fallback.rs` y `repos/fs/src/devfs/catalog.rs`, wrapper
   `dynamic::plan_main` en `repos/services/src/dynamic/mod.rs`); el codec
   rtnetlink ya vive en `repos/abi-linux/src/dispatch/net/`.
4. **Fase 4 (paquete base presente)**: manifiesto `abi-linux.toml`
   (`contract_tests=50`, `adapter_tests=723`) y `PKGBUILD` de
   `kavrion-abi-linux` existentes; el perfil Arch-compat activa la feature
   `abi-linux` y el default native-only no la enlaza. Quedan la firma del
   adaptador (`signed=false`) y la activación modular completa.

Véase [`tecnica.md`](tecnica.md) §7 y [`docs/README.md`](README.md) § Límites,
deuda y próximos pasos.
