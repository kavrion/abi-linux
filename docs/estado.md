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
  `abi-linux/src/dispatch/` (136 archivos `.rs`), con toda la uAPI Linux
  extraída de `services`/`fs`/`net`/`gfx`/`drivers` y las políticas/codecs de
  la pasada de extracción/neutralización de 2026-12-29: red
  (`dispatch/net/{sockopt_uapi.rs,cmsg.rs,unix_addr.rs,netlink_uapi.rs,
  netlink/{wire,generic,uevent,route/**}}`, mapeos numéricos/wire rtnetlink en
  `netlink/route/linux.rs`, codecs de ruta en `route/{wire,route_wire}.rs` y
  `pending_address_writer` en `net.rs`), input/DRM/device policy
  (`dispatch/io/{input.rs,input/{uapi,hid,firmware,tests}.rs,drm/{uapi.rs,
  ioctl_numbers.rs,convert.rs,gem,kms,props,atomic,syncobj,wire,user,master}.rs,
  console.rs}`, `io::install_device_policy()` con nodos input 13/64, firmware y
  DRM 226/0/128 más hooks de lifecycle/VT, y `BLK*` con `fd_block_device` en
  `io.rs`), proceso/exec/credenciales (`dispatch/process/{priority.rs,rlimit.rs,
  exec/{linux_elf.rs,auxv.rs,mod.rs}}.rs`, `exec_format.rs`, `dispatch/process.rs`
  con máscaras POSIX de wait status y `dispatch/cred.rs` con
  `CredentialTransitions`), montajes/FS (`dispatch/fs/{mount.rs,mount_api.rs,
  fd_seals.rs,meta.rs,mutate.rs,io.rs}`, `dispatch/mount_api.rs` y
  `dispatch/namespace.rs`; hooks de layout raíz Linux, montajes virtuales
  proc/sysfs/devpts/cgroup2, cleanup cgroup, autorizaciones mount/mknod/
  capability, modo de nodo socket, `FsContextHook`, inyección de tmpfs
  `mode=1777`, codec `F_SEAL_*`, `encode_linux_dev` en `meta.rs` y decodificación
  `dev_t` en `mutate.rs`, y mapeo `nstype` a `NamespaceKind`), `dispatch/misc.rs`
  (`EFD_*`/`EventfdFlags`), consola/termios/ioctls (`dispatch/io/console.rs`),
  poll/select (`dispatch/{poll.rs,select.rs}` con límite 1024 y rutas
  especiales), SysV IPC (`dispatch/sysvipc/{uapi,message,semaphore}.rs`), klog
  (`linux_views/kmsg.rs`) y time/rlimit. Usa las APIs neutrales de
  `kernel-services`: `user_mem` (wrapper `dispatch/user.rs` que devuelve
  `Errno`), `console_io`, `timer`/`timer::posix`, `poll_support`, `select`,
  `sysvipc`, `process::{limits,prctl,priority}`, `init`, result encoder y
  `process::policy`. `install_kernel_hooks()` registra result encoder, hooks de
  red, `io::install_device_policy()`, hooks de política seccomp
  (`reset`/`inherit`), exec-formato (que instala montajes, prioridad CFS y umask
  `0o022`), `security_uapi`, `waitid`/`wait4`, signal-wait, signalfd, inotify,
  poll/select, SysV IPC y signal-frame. `linux_views::install()` instala `/proc`,
  `/sys`, cgroup2, `/dev`, `/dev/pts` y `/dev/kmsg` en los contenedores
  neutrales de `kernel-fs`; el parser Linux de `uevent` vive en
  `linux_views/sysfs/uevent.rs` y `devpts` usa el `device_number` neutral como
  `encode_rdev`. `dispatch/signal.rs` traduce señales/flags
  (`service_signal`/`linux_signal`, `translate_sa_flags*`), reconstruye
  `sigaction` en `oldact` y usa booleanos en `signalfd4` y timers POSIX;
  `dispatch/process.rs` serializa `siginfo_t` de `waitid` y wait status de
  `wait4`; `dispatch/inotify.rs` traduce `IN_*` ↔ `NotifyMask`; `dispatch/net.rs`
  convierte `NetSocket::take_error()` a errno positivo en `SO_ERROR`, instala
  hooks de netlink y el escritor de direcciones pendientes.
- Política de entrada/memoria Linux: `linux_entry.rs` instala el layout x86_64
  (`rax`/`rdi,rsi,rdx,r10,r8,r9`/`rax`), `LINUX_FMASK=0x257fd5`,
  `LINUX_ENTRY_LAYOUT`, el hook `int 0x80` (argumentos
  `rbx`/`rcx`/`rdx`/`rsi`/`rdi`/`rbp`) y la política W^X `AllowUser`, única
  instalación de `AllowUser` en el workspace; `kernel-core` usa
  `WriteExecutePolicy::Strict` por defecto. `dispatch/process/exec/mod.rs`
  instala la política W+X de mapeo Linux (anónimo privado) mediante
  `set_exec_map_policy` y el umask neutral `0o022`; `process/priority.rs` instala
  la tabla CFS y el mapeo de `nice` con `set_priority_weight_hook`. El perfil
  nativo usa el layout neutral y W^X estricta.
- Runtime Linux opcional: `user_runtime/{rt,io,init}.rs` bajo la feature
  `user-runtime` (default). `repos/user` (`kernel-user`) es ahora userland
  nativo KNA-1 sobre `kavrion-abi`; `kernel-user` tiene 22 tests y no depende
  de `abi-linux`.
- Suite de host: **880 tests** con el default (`kernel-adapter` +
  `user-runtime`) = 60 de contrato + 820 de adaptador, incluidos `linux_entry`,
  `user_runtime`, `security_uapi`, `linux_views` y los tests movidos de
  servicios/fs/net/gfx; **50 tests** con `--no-default-features`, todos en
  `#[cfg(test)] mod tests` dentro de `src/`. El manifiesto `abi-linux.toml`
  declara `contract_tests=60`, `adapter_tests=820`; `signed=false` queda
  pendiente de la firma del propietario.

## Relación con el kernel y con `kavrion-abi`

- `repos/abi-native` es la personalidad nativa y no depende de `abi-linux`.
- `repos/kernel/src/abi.rs` registra `NativePersonality` siempre y
  `LinuxPersonality` solo con `#[cfg(feature = "abi-linux")]`; despacha según el
  `AbiId` de la tarea. El build por defecto de `kernel` es native-only
  (`default = ["abi-native"]`) y no incluye `abi-linux`; el perfil Arch-compat
  activa la feature `abi-linux` y fija PID 1 a `AbiId::LINUX`. Sin la feature,
  `repos/kernel/src/native.rs` ejecuta el init nativo KNA-1 de línea.
- `repos/services` (`kernel-services`, 773 tests) concentra los servicios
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
  arch/systemd/hyprland/xpm, `contract_tests=60`, `adapter_tests=820`;
  `signed=false` queda pendiente de firma del propietario) y el `PKGBUILD` de
  `kavrion-abi-linux` (provides `abi-linux`, depends `kavrion-kernel`, instala
  `/usr/lib/kavrion/abis/abi-linux/manifest.toml`).
- Validación local vigente (2026-12-30): workspace con **3251 tests** passed /
  0 failed / 7 ignored; `fmt --check`, clippy workspace all-targets, bare-metal
  default y `abi-linux`, clippy UEFI `--features uefi,abi-linux`, builds
  native-only y UEFI release, `cargo tree` default sin `abi-linux`, tests de
  packaging y gate de `repos/tests/userland/build.sh` (default rc=2; explícito
  `KAVRION_ABI=linux` OK) en verde. No se ejecutaron QEMU/libvirt/E2E, builds de
  ISO, `xtask image`, `mkxiso`, `xpm`/`xpkg`/`xpm-aur`.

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
  de librería ni al modo `no_std` de producción. El catálogo devfs Linux de
  pruebas vive en `repos/services/src/vfs/state/test_support.rs` bajo
  `cfg(test)`/`test-support`; producción usa el catálogo neutral vacío o el
  instalado por `abi-linux`.
- **Neutralidad y propiedad tras el corte de 2026-12-29:**
  - `kernel-core` usa `WriteExecutePolicy::Strict` por defecto y `AllowUser`
    solo lo instala `abi-linux/src/linux_entry.rs`; no queda `AllowUser` por
    defecto en el núcleo.
  - `kernel-services` expone hooks/APIs neutrales para prioridad, mapas W+X de
    exec, umask, sellos, layout/montajes virtuales, autorizaciones mknod/mount,
    modo de nodo socket, fscontext, waitid/wait status, direcciones pendientes
    de sockets, DRM lifecycle/VT, input, firmware y red; no conserva la
    uAPI/tablas Linux ni el wrapper de producción
    `dynamic::plan_main(&Elf64Header)` (queda `plan_main_image` neutral y el
    parseo ELF64 Linux en `dispatch/process/exec/linux_elf.rs`).
  - `kernel-fs` usa fallbacks neutrales vacíos en `sysfs/fallback.rs` y
    `devfs/catalog.rs` (las vistas/catálogos Linux viven en
    `abi-linux/src/linux_views/`); `kernel-net` conserva solo el modelo neutral
    (`network`/`netlink::route`) y `services/src/net/route.rs` convierte
    semánticamente.
- **Codecs de wire de protocolo:** la uAPI y el codec rtnetlink (`linux_errno`,
  mapeos de `AF_*`, `ARPHRD_*`, `IF_OPER_*`, `RT_SCOPE_*`, `RTPROT_*`, `RTN_*`,
  `RT_TABLE_*`, etc.) viven en `repos/abi-linux/src/dispatch/net/`
  (`netlink_uapi.rs`, `netlink/route/linux.rs`, `route/wire.rs`,
  `route/route_wire.rs`); el modelo neutral y su API pública quedan en
  `repos/net/src/network` y `repos/net/src/netlink/route.rs`. `kernel-fs`
  mantiene `wire_error`/`map_wire_error` para `Rlerror` de 9P2000.L en
  `repos/fs/src/ninep/wire.rs`. Son codecs de protocolo, no deuda de frames ABI
  de userspace; se documentan en sus crates.
- **Deuda restante honesta:** `abi-linux.toml` `signed=false` (sin clave del
  propietario en el workspace); faltan `Rusage`, `SigAction` y `SigSet` en
  `structs.rs`. En servicios queda un modelo neutral/POSIX acotado: sesión/tty/
  fork (`services/src/process/session.rs:85-170`,
  `services/src/process/tty.rs:32-118`, `services/src/process/fork.rs:57,280` y
  `services/src/process/limits.rs`), DAC chmod/chown
  (`services/src/vfs/permissions.rs:197-245`), nombres de opciones tmpfs
  (`services/src/fd/mount.rs:291-333`), rutas de nodo y formato sysfs DRM
  (`services/src/drm/mod.rs:47-49,170-178` y `services/src/drm/sysfs_hooks.rs`),
  `ping_group_range` (movido a `abi-linux/src/dispatch/net/ping_group_range.rs`), comentarios
  `CLONE_NEWUTS` (`services/src/process/uts.rs`) y el catálogo devfs de
  test-support (`services/src/vfs/state/test_support.rs`). En `repos/fs`,
  `ninep/wire.rs:5` mantiene la tabla de errores 9P2000.L como contrato de
  protocolo y quedan comentarios sobre vistas Linux (`lib.rs:22`,
  `sysfs/input.rs`, `sysfs/net.rs`, `drm_connectors.rs`; `fd/ops/meta.rs:398`
  menciona `/dev/ttyS0`). Los fixtures Linux x86_64 viven en
  `repos/tests/userland/linux/`; `build.sh` está gateado (default rc=2; solo
  construye con `KAVRION_ABI=linux` o `KAVRION_BUILD_LINUX_FIXTURES=1`) y
  `linux/compositor.rs` usa uAPI DRM Linux local. Los servicios/servidores
  KNA-1 nativos completos (`TASK_SPAWN`, transferencia de handles IPC, VM
  shared/reserve/guard/parcial, timers wait-queue), el userland ring3 nativo,
  ARM/aarch64, microkernel, los timers KNA con polling/yield, el release
  firmado y el hardware físico son el siguiente gran bloque.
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
  manifiesto está sincronizado en 50/820 (880 tests con adaptador).

## Próximos pasos

1. **Fase 1 (completada)**: capa Linux separada, contrato movido, `convert`,
   `personality` y tipos neutrales compartidos.
2. **Fase 2 (completada)**: dispatcher movido a `abi-linux/src/dispatch/` como
   adaptador sobre `kernel-services`, con feature `kernel-adapter` desactivable
   para userland; se movieron aquí seccomp (motor), frame de señal,
   `security_uapi/`, `linux_views/`, `user_runtime/` y toda la uAPI/política
   Linux extraída de core/services/fs/net/gfx/drivers, y se instalan
   hooks/vistas con `install_kernel_hooks()`/`linux_views::install()`;
   `repos/user` es userland nativo KNA-1 sobre `kavrion-abi`.
3. **Fase 3**: completar los tipos/constantes Linux pendientes (`Rusage`,
   `SigAction`, `SigSet`) y revisar la deuda residual honesta de servicios
   (sesión/tty/fork POSIX, DAC chmod/chown, nombres de opciones tmpfs, rutas/
   sysfs DRM, `ping_group_range`, comentarios UTS y catálogo devfs de
   test-support) y de `kernel-fs` (tabla 9P2000.L y comentarios de vistas). Los
   codecs rtnetlink ya viven en `repos/abi-linux/src/dispatch/net/netlink/route/linux.rs`
   y los de ruta en `repos/abi-linux/src/dispatch/net/netlink/route/`.
4. **Fase 4 (paquete base presente)**: manifiesto `abi-linux.toml`
   (`contract_tests=60`, `adapter_tests=820`) y `PKGBUILD` de
   `kavrion-abi-linux` existentes; el perfil Arch-compat activa la feature
   `abi-linux` y el default native-only no la enlaza. Quedan la firma del
   adaptador (`signed=false`) y la activación modular completa.

Véase [`tecnica.md`](tecnica.md) §7 y [`docs/README.md`](README.md) § Límites,
deuda y próximos pasos.
