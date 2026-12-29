# abi-linux — contrato

## Propósito

`repos/abi-linux` contiene el crate `abi-linux` (import `abi_linux`), la
personalidad de compatibilidad Linux x86_64 para Kavrion. Es la única casa del
contrato Linux de userspace: números de syscall, `errno`, flags, estructuras
`repr(C)`, capabilities, señales, sockets, montaje, cuotas, `seccomp`,
`statfs`, tiempos y la identidad Linux. También traduce ese contrato a las
primitivas neutrales de `kavrion-abi`, actúa como adaptador `AbiPersonality`
para `AbiId::LINUX`, aloja el motor seccomp (`src/seccomp/`) y el codec Linux
del frame de señal (`src/signal_frame.rs`), y contiene el dispatcher Linux
(`src/dispatch/`) como adaptador fino sobre `kernel-services`.

El contrato sin features depende solo de `kavrion-abi` y no enlaza servicios
del kernel (`seccomp::abi` es contrato siempre). La feature `kernel-adapter`
(default del crate) activa `kernel-core` y `kernel-services` (con `pub use
kernel_services`) y compila `dispatch/` (136 archivos `.rs`),
`linux_entry.rs`, `signal_frame.rs`/`security_uapi/`/`linux_views/` y el motor
seccomp; la feature `user-runtime` (también default) compila el runtime Linux
opcional `user_runtime/`. Para consumidores
de biblioteca/kernel se usa `default-features = false` (o solo
`kernel-adapter`). `repos/kernel` declara `abi-linux` como dependencia opcional
con `default-features = false, features = ["kernel-adapter"]` y solo la enlaza
con la feature `abi-linux` (perfil Arch-compat); su default es native-only.
`kernel-user` ya no depende de `abi-linux`: el userland nativo KNA-1 vive en
`repos/user` y el runtime Linux en `abi_linux::user_runtime`. El repo incluye
el manifiesto `abi-linux.toml` (schema 1, `default=false`; `signed=false`
pendiente de firma del propietario) y `PKGBUILD` de `kavrion-abi-linux`.

## Contenido

| Módulo | Qué define |
|---|---|
| `lib` | Declara módulos, aplica `no_std` y `forbid(unsafe_code)` fuera de tests (salvo los wrappers asm del runtime Linux en bare-metal con `user-runtime`), gatea `dispatch`/`linux_entry`/`signal_frame`/seccomp con `kernel-adapter` y `user_runtime` con `user-runtime`, hace `pub use kernel_services` con `kernel-adapter` y reexporta `ErrnoExt`, `Errno`, `Result`, `LinuxPersonality`, `LinuxSyscallHandler`, `CloneArgs`, `Gid`, `Ino`, `Mode`, `Off`, `Pid`, `Size`, `SyscallResult` y `Uid`. |
| `linux_entry` (feature `kernel-adapter`) | Instala en `kernel-core` el `SyscallEntryLayout` Linux (`rax`/`rdi,rsi,rdx,r10,r8,r9`/`rax`, `FMASK=0x257fd5`), el hook `int 0x80` con argumentos `rbx`/`rcx`/`rdx`/`rsi`/`rdi`/`rbp` y la política W^X `AllowUser`, única instalación de esa política en el workspace (el default de core es `Strict`). | `LINUX_FMASK`, `LINUX_ENTRY_LAYOUT`, `install`, `uninstall`, `dispatch_int80`. |
| `user_runtime` (feature `user-runtime`) | Runtime Linux opcional movido de `kernel-user`: wrappers `syscall` Linux, E/S de consola y plan de init Linux. | `rt::*`, `io::*`, `init::*`. |
| `dispatch` (feature `kernel-adapter`) | Antiguo `kernel/src/syscall/`: handlers de syscalls Linux sobre `kernel-services` (`user_mem`, `console_io`, `timer`/`posix`, `poll_support`, `select`, `sysvipc`, `process::{limits,prctl,priority}`, `init`, etc.) y toda la uAPI/política Linux extraída: red/netlink (`net/{sockopt_uapi,cmsg,unix_addr,netlink_uapi,netlink/**}`, mapeo rtnetlink en `net/netlink/route/linux.rs`, codecs de ruta en `net/netlink/route/{wire,route_wire}.rs` y `pending_address_writer` en `net.rs`), input/DRM/device policy (`io/{input,input/{uapi,hid,firmware},drm/{uapi,ioctl_numbers,convert,gem,kms,props,atomic,syncobj,wire,user,master},console}`, `io::install_device_policy()` con nodos input 13/64, firmware y DRM 226/0/128 más hooks de lifecycle/VT, y `BLK*` con `fd_block_device` en `io.rs`), proceso/exec/rlimit/credenciales (`process/{priority,rlimit,exec/{linux_elf,auxv},...}`, `exec_format`, `process.rs` con máscaras de wait status, `cred.rs` con `CredentialTransitions`), montajes/FS (`fs/{mount,mount_api,fd_seals,meta,mutate,io}`, `mount_api.rs`, `namespace.rs` con mapeo `NamespaceKind`; hooks de layout raíz Linux, montajes virtuales proc/sysfs/devpts/cgroup2, cleanup cgroup, autorizaciones mount/mknod/capability, modo de nodo socket, `FsContextHook`, inyección tmpfs `mode=1777`, codec `F_SEAL_*`, device numbers `encode_linux_dev`/`device_number`), `misc.rs` (`EFD_*`/`EventfdFlags`), consola/termios/ioctls (`io/console.rs`), poll/select (`poll`, `select` con límite 1024 y rutas especiales), SysV IPC (`sysvipc/`), klog y time. Incluye `dispatch/user.rs` como wrapper `Errno` de `kernel_services::user_mem`, adaptadores que devuelven `-errno`, `install_result_encoder()` y `install_kernel_hooks()` (result encoder, hooks de red, `io::install_device_policy()`, hooks de política seccomp `reset`/`inherit`, exec-formato con montajes/prioridad CFS/umask `0o022`, `security_uapi`, `waitid`/`wait4`, signal-wait, signalfd, inotify, poll/select, SysV IPC y signal-frame). |
| `security_uapi` (feature `kernel-adapter`) | File caps `security.capability`/`VFS_CAP_*`, securebits y transformación de privilegios en exec con hooks `ExecPolicyHook`/`FilePrivilegeReader`/`PrivilegePolicy`. |
| `linux_views` (feature `kernel-adapter`) | Vistas Linux completas (`proc/`, `sysfs/`, `cgroup2/`, `devfs/`, `devpts/`, `kmsg.rs`, `uapi.rs`) instaladas en los contenedores neutrales de `kernel-fs` con `install()`; incluye el parser Linux de `uevent` en `sysfs/uevent.rs` y usa `device_number` neutral vía `encode_rdev` en `devpts`. |
| `caps` | `CAP_LAST_CAP=40`, `CAP_*` (0..=40), `LINUX_CAPABILITY_VERSION_1/2/3`, `capability_data_entries`, `CapUserHeader` (8 bytes) y `CapUserData` (12 bytes). |
| `convert` | `From<KvError> for Errno`, `From<Errno> for KvError`, trait `ErrnoExt { as_errno }` y función `result(KvResult<T>)`. Es el único puente auditado de errores. |
| `errno` | `Errno` (`repr(i32)` con valores Linux x86_64), `as_i32`, `as_i64`, `from_i32` y `Result<T>`. |
| `flags` | Reexporta `OpenFlags`, `AccessMode`, `xattr` y `XATTR_*` de `kavrion-abi`; define los flags Linux-only `MapFlags`, `ProtFlags`, `CloneFlags`, `StatxMask`, `EpollFlags` y `FutexFlags`. |
| `identity` | Reexporta `PRODUCT`, `PRODUCT_VERSION`, `RELEASE`, `VERSION`, `MACHINE`, `VERSION_LINE`, `OS_RELEASE` y `VERSION_SYSCTL` de `kavrion-abi`; añade `SYSNAME="Linux"` para `uname(2)`. |
| `mount` | Reexporta los `MOUNT_ATTR_*` de los bits neutrales; define `FSOPEN_CLOEXEC`, `FSMOUNT_CLOEXEC`, `OPEN_TREE_*`, `AT_RECURSIVE`/`AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`, `MOVE_MOUNT_*`, `MountAttr` (32 bytes) y `fsconfig::*`. |
| `personality` | `LinuxSyscallHandler`, `LinuxPersonality`, descriptor con `id=LINUX`, `name="linux"`, contrato 1.0, runtime 6.0, capacidades `LINUX_COMPAT|HANDLE_TRANSFER|COEXISTENT` y `error_value = -errno`; implementa `AbiPersonality`. |
| `quota` | `USRQUOTA`/`GRPQUOTA`/`PRJQUOTA`/`MAXQUOTAS`, `SUBCMDMASK`/`SUBCMDSHIFT`, comandos `Q_*`, `qcmd`, `QIF_*` y `Dqblk` (72 bytes). |
| `seccomp` | `seccomp/abi.rs` (siempre): `AUDIT_ARCH_X86_64`, `BPF_MAXINSNS`, `SECCOMP_*`, `SockFilter` (8 bytes), `SockFprog` (16 bytes) y `SeccompData` (64 bytes). `seccomp/engine.rs` (con `kernel-adapter`): motor BPF clásico por slot, herencia/reset, `install_filter`, `decode_action`, `evaluate_syscall`, `SeccompResult` y helpers de política (`force_policy_trap`/`terminate_current_for_policy`). |
| `signal` | `Signal`, constantes `SIG*`, módulos `action`, `sig`, `sfd` y `sigev`, y `SI_USER`/`SI_QUEUE`/`SI_TIMER`/`SI_TKILL`; `dispatch/signal.rs` traduce con `service_signal`/`linux_signal`, `translate_sa_flags`/`translate_sa_flags_to_linux`, reconstruye `sigaction` en `oldact` y usa booleanos en `signalfd4` y timers POSIX neutrales. |
| `signal_frame` (feature `kernel-adapter`) | Codec Linux x86_64 del frame de señal: `rt_sigframe`, `siginfo_t`, `ucontext_t`, `handler_frame`, `sigreturn`, validación canónica ring3 y altstack; `install_signal_frame_hooks()` registra `deliver`/`sigreturn` en `kernel-services`. |
| `socket` | `Ucred` (alias de `PeerCredentials`, 12 bytes) y `CmsgHdr` (16 bytes) para mensajes de control de sockets. |
| `statfs` | Magias `*_MAGIC` y bits de `f_flags` en el módulo `st`. |
| `structs` | Reexporta de `kavrion_abi::types` solo `Timespec`. Define localmente todos los layouts POSIX/Linux movidos desde neutral: `Timeval` (16), `Rlimit` (16), `Itimerval` (32), `Itimerspec` (32), `Termios` (36 bytes), `WinSize` (8), `SignalfdSiginfo` (128 bytes), `UtsName` (390), `SigEvent` (64) y `SockaddrIn` (16), además de `Stat` (144 bytes), `OpenHow` (24), `XattrArgs` (16), `IoVec` (16), `PollFd` (8), `Fsid` (8), `Statfs` (120), `SockaddrNl` (12), `SockaddrUn` (110), `StatxTimestamp` (16), `Statx` (256), `EpollEvent` (`repr(C, packed)`, 12), `CloneArgs` (88; `SIZE_VER0=64`, `SIZE_VER1=80`, `SIZE_VER2=88`), `LinuxDirent` (cabecera 18) y `LinuxDirent64` (cabecera 19); reexporta `Ucred`/`CmsgHdr`. |
| `syscall` | Números Linux x86_64 `nr::*`, `MAX_NR=466`, módulos `inotify`, `ioprio` (`WHO_*`, `CLASS_*`, `prio_value`/`prio_class`/`prio_data`) y `waitid`. |
| `time` | Reexporta `CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC`, `NSEC_PER_SEC_U64` y `Timespec` desde `kavrion-abi`, y `Timeval`/`Itimerspec`/`Itimerval` desde `structs`; añade `tfd::*`. |
| `types` | Reexporta los escalares neutrales `Pid`/`Uid`/`Gid`/`Mode`/`Dev`/`Ino`/`Off`/`Size`/`ClockId` y `seek`; define `SyscallResult`, `STDIN/STDOUT/STDERR_FILENO` y los módulos `at`, `wait` y `rename`. |

## Reglas del contrato

- `no_std` fuera de tests y `forbid(unsafe_code)` fuera de tests (los tests del
  dispatcher usan `unsafe` para mapear páginas de usuario de prueba). Sin
  features la única dependencia es `kavrion-abi`; con `kernel-adapter` se añaden
  `kernel-core` y `kernel-services`. No se permiten crates externos.
- Compatibilidad Linux: solo se añade; nunca se cambia un número, bit, tamaño u
  offset existente de la ABI de userspace x86_64. Los valores nuevos se añaden
  junto a los existentes y con test canónico.
- `repr(C)` en todo lo que cruza la frontera de syscall; los tests fijan
  tamaños, alineaciones y offsets contra Linux x86_64.
- `convert` es el único puente entre `KvError` y `Errno`. El núcleo devuelve
  errores neutrales; solo el adaptador Linux produce `-errno`.
- Los tipos compartidos que siguen en `kavrion-abi` (escalares, `Timespec`,
  `PeerCredentials`/`Ucred`, `OpenFlags`/`AccessMode`, xattr, identidad de
  producto, bits `MOUNT_ATTR_*` y `CLOCK_*`) se reexportan desde `kavrion-abi`
  para mantener una única identidad de tipo; todos los layouts POSIX/Linux de
  tiempo, terminal, límites y señales (`Timeval`, `Rlimit`, `Itimerval`,
  `Itimerspec`, `Termios`, `WinSize`, `SigEvent`, `SignalfdSiginfo`,
  `SockaddrIn` y `UtsName`) están en `structs.rs`.
- `seccomp::abi` es contrato siempre; `seccomp::engine` y `signal_frame` se
  gatean con `kernel-adapter`. El motor seccomp y el codec de frame están aquí
  (no en `kernel-services`); `dispatch::install_kernel_hooks()` registra los
  hooks neutrales.
- `LinuxPersonality` implementa `AbiPersonality` y se registra en la
  composición del kernel; no llama directamente a otra personalidad.
- `dispatch/` es un adaptador Linux: el estado neutral de procesos,
  descriptores, VFS, red, consola, timers, poll/select, SysV IPC y
  límites/prioridades/prctl vive en `kernel-services`; aquí se valida ABI, se
  traducen errores y se concentran las políticas/codecs Linux (prioridad CFS y
  `nice`, parseo ELF64, transiciones de credenciales y wait status, umask
  `0o022` y W+X de exec, `F_SEAL_*`, layout/montajes/autorización/fscontext y
  tmpfs `mode=1777`, device numbers Linux, DRM master/auth/VT y nodos, input
  uAPI, mapeo rtnetlink, parser `uevent`, eventfd, namespaces, `BLK*` y
  `pending_address_writer`) y las completions propias (`nanosleep`, `timerfd`,
  `settimeofday`).

## Referencias canónicas

- Decisiones de diseño, traducción y cobertura: [`tecnica.md`](tecnica.md).
- Archivos, módulos, tests y límites: [`estructura.md`](estructura.md) y
  [`docs/README.md`](README.md).
- Estado, deuda y fases: [`estado.md`](estado.md).
