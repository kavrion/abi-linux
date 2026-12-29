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
kernel_services`) y compila `dispatch/` (62 archivos), `signal_frame.rs` y el
motor seccomp; para userland se usa `default-features = false`. `repos/kernel`
declara `abi-linux` como dependencia opcional y solo la enlaza con la feature
`abi-linux` (perfil Arch-compat); su default es native-only. `kernel-user` la
usa con `default-features = false` (solo contrato). El repo ya incluye el
paquete base: manifiesto `abi-linux.toml` (schema 1, `default=false`) y
`PKGBUILD` de `kavrion-abi-linux` (instala
`/usr/lib/kavrion/abis/abi-linux/manifest.toml`).

## Contenido

| Módulo | Qué define |
|---|---|
| `lib` | Declara módulos, aplica `no_std`/`forbid(unsafe_code)` fuera de tests, gatea `dispatch`, `signal_frame` y el motor seccomp con `kernel-adapter`, hace `pub use kernel_services` con la feature y reexporta `ErrnoExt`, `Errno`, `Result`, `LinuxPersonality`, `LinuxSyscallHandler`, `CloneArgs`, `Gid`, `Ino`, `Mode`, `Off`, `Pid`, `Size`, `SyscallResult` y `Uid`. |
| `dispatch` (feature `kernel-adapter`) | Antiguo `kernel/src/syscall/`: handlers de syscalls Linux sobre `kernel-services` (`user_mem`, `console_io`, `timer`/`posix`, `poll_support`, `select`, `sysvipc`, `process::{limits,prctl,priority}`, `init`, etc.). Incluye `dispatch/user.rs` como wrapper `Errno` de `kernel_services::user_mem`, adaptadores finos que devuelven `-errno`, `install_result_encoder()` y `install_kernel_hooks()` (result encoder, hooks de política seccomp, `waitid`/`wait4`, signal-wait, signalfd, inotify y signal-frame). |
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
| `structs` | Reexporta de `kavrion_abi::types` `Timespec`, `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerspec` e `Itimerval`. Define localmente los layouts Linux movidos desde neutral: `SignalfdSiginfo` (128 bytes), `UtsName` (390), `SigEvent` (64) y `SockaddrIn` (16), además de `Stat` (144 bytes), `OpenHow` (24), `XattrArgs` (16), `IoVec` (16), `PollFd` (8), `Fsid` (8), `Statfs` (120), `SockaddrNl` (12), `SockaddrUn` (110), `StatxTimestamp` (16), `Statx` (256), `EpollEvent` (`repr(C, packed)`, 12), `CloneArgs` (88; `SIZE_VER0=64`, `SIZE_VER1=80`, `SIZE_VER2=88`), `LinuxDirent` (cabecera 18) y `LinuxDirent64` (cabecera 19); reexporta `Ucred`/`CmsgHdr`. |
| `syscall` | Números Linux x86_64 `nr::*`, `MAX_NR=466`, módulos `inotify`, `ioprio` (`WHO_*`, `CLASS_*`, `prio_value`/`prio_class`/`prio_data`) y `waitid`. |
| `time` | Reexporta `CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC`, `NSEC_PER_SEC_U64`, `Timespec`, `Timeval`, `Itimerspec`, `Itimerval` desde `kavrion-abi`; añade `tfd::*` y `Timeval::from_micros`. |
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
  `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerval`, `Itimerspec`,
  `PeerCredentials`/`Ucred`, `OpenFlags`/`AccessMode`, xattr, identidad de
  producto, bits `MOUNT_ATTR_*` y `CLOCK_*`) se reexportan desde
  `kavrion-abi` para mantener una única identidad de tipo; lo Linux-only
  permanece en este crate, incluidos `SigEvent`, `SignalfdSiginfo`,
  `SockaddrIn` y `UtsName` movidos desde neutral.
- `seccomp::abi` es contrato siempre; `seccomp::engine` y `signal_frame` se
  gatean con `kernel-adapter`. El motor seccomp y el codec de frame están aquí
  (no en `kernel-services`); `dispatch::install_kernel_hooks()` registra los
  hooks neutrales.
- `LinuxPersonality` implementa `AbiPersonality` y se registra en la
  composición del kernel; no llama directamente a otra personalidad.
- `dispatch/` es un adaptador fino: el estado de procesos, descriptores, VFS,
  red, consola, timers, poll/select, SysV IPC y límites/prioridades/prctl vive
  en `kernel-services`; aquí solo se valida ABI, se traducen errores y se
  conservan completions propias (`nanosleep`, `timerfd`, `settimeofday`).

## Referencias canónicas

- Decisiones de diseño, traducción y cobertura: [`tecnica.md`](tecnica.md).
- Archivos, módulos, tests y límites: [`estructura.md`](estructura.md) y
  [`docs/README.md`](README.md).
- Estado, deuda y fases: [`estado.md`](estado.md).
