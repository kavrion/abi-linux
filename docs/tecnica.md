# abi-linux — documentación técnica

**Versión:** 0.1 · **Fase:** 2/3 del refactor ABI · **Tests de host:** 404 (49 contrato + 355 dispatcher/seccomp/signal_frame/hooks)

## 1. Propósito

`abi-linux` es la personalidad Linux x86_64 de Kavrion. Concentra el contrato
de userspace Linux (errno, números de syscall, flags, estructuras `repr(C)`,
capabilities, señales, sockets, montaje, cuotas, `seccomp`, `statfs`, tiempos e
identidad Linux), el motor seccomp (`src/seccomp/`), el codec Linux del frame
de señal (`src/signal_frame.rs`), lo traduce a las primitivas neutrales de
`kavrion-abi` y aloja el adaptador kernel Linux (`src/dispatch/`, antes
`kernel/src/syscall/`) sobre los servicios neutrales de `kernel-services`. El
núcleo y `abi-native` no dependen de ella.

## 2. Capa y dependencias

- Capa: personalidad ABI Linux + adaptador kernel Linux opcional.
- Sin features depende solo de `kavrion-abi` (contrato standalone para
  userland, `default-features = false`).
- La feature `kernel-adapter` (default del crate para tests/kernel) activa
  `kernel-core` y `kernel-services` (con `pub use kernel_services`) y compila
  `dispatch/` (62 archivos), `signal_frame.rs` y `seccomp/engine.rs`.
  `seccomp::abi` compila siempre en el contrato; `kernel-services` no depende
  de `abi-linux`/`abi-native`.
- `abi-native` no depende de este crate. `repos/kernel` declara `abi-linux` como
  dependencia opcional: su default (`abi-native`) es native-only y no enlaza
  `abi-linux`; la feature `abi-linux` la activa para el perfil Arch-compat
  (systemd/hyprland/xpm). `kernel-user` la declara con
  `default-features = false` (solo contrato, sin `kernel-services`). El paquete
  base ya existe en el repo: `abi-linux.toml` (schema 1, `default = false`) y
  `PKGBUILD` de `kavrion-abi-linux`.
- `no_std` fuera de tests, `forbid(unsafe_code)` fuera de tests (los tests del
  dispatcher mapean páginas de usuario con `unsafe`), sin `std` ni crates
  externos. Los tests del dispatcher activan la feature `test-support` de
  `kernel-services` (dev-dependency con `features = ["test-support"]`) para
  exponer sus helpers de prueba sin afectar al build normal; `lib.rs` hace
  `pub use kernel_services` con `kernel-adapter`.

## 3. Decisiones de diseño

1. **Separación del contrato Linux.** Todo lo específico de Linux que antes
   ocupaba el antiguo `kernel-abi` se movió aquí: `caps`, `errno`, flags
   Linux-only, `identity` con `SYSNAME="Linux"`, `mount` con `MOUNT_ATTR_*`,
   `quota`, `seccomp`, `signal`, `signal_frame`, `socket`, `statfs`, `structs`,
   `syscall`, `time` y `types`. `kavrion-abi` conserva solo las primitivas
   neutrales KNA-1 y los tipos compartidos que siguen en servicios.
2. **Identidad de tipos compartida.** Todo lo que ya es neutral se reexporta en
   lugar de duplicarse:
   - `types` reexporta `Pid`, `Uid`, `Gid`, `Mode`, `Dev`, `Ino`, `Off`,
     `Size`, `ClockId` y `seek` de `kavrion-abi`, y añade `SyscallResult`,
     `STD*_FILENO`, `at::*`, `wait::*` y `rename::*`.
   - `flags` reexporta `OpenFlags`, `AccessMode`, `xattr` y `XATTR_*`; los
     flags Linux-only (`MapFlags`, `ProtFlags`, `CloneFlags`, `StatxMask`,
     `EpollFlags`, `FutexFlags`) viven aquí.
   - `identity` reexporta `PRODUCT`, `PRODUCT_VERSION`, `RELEASE`, `VERSION`,
     `MACHINE`, `VERSION_LINE`, `OS_RELEASE` y `VERSION_SYSCTL`, y añade
     `SYSNAME="Linux"`.
   - `socket` reexporta `PeerCredentials` como `Ucred` y define `CmsgHdr`.
   - `structs` reexporta de `kavrion-abi` `Timespec`, `Timeval`, `Rlimit`,
     `Termios`, `WinSize`, `Itimerspec` e `Itimerval`, y `Ucred`/`CmsgHdr` de
     `socket`; define localmente los layouts Linux movidos `SignalfdSiginfo`
     (128), `UtsName` (390), `SigEvent` (64) y `SockaddrIn` (16), además de los
     Linux-only (`Stat`, `OpenHow`, `Statfs`, `CloneArgs`, `EpollEvent`,
     dirents, etc.).
   - `mount` reexporta los bits neutrales con los alias `MOUNT_ATTR_*`.
   - `time` reexporta `CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC`,
     `NSEC_PER_SEC_U64`, `Timespec`, `Timeval`, `Itimerspec` e `Itimerval` de
     `kavrion-abi`; añade `tfd::*`.
3. **Errores y traducción (`errno.rs`, `convert.rs`).** `Errno` es
   `repr(i32)` con los valores Linux x86_64 (`EPERM=1`..`EHWPOISON=133`),
   `as_i32`, `as_i64` (negativo para `rax`), `from_i32` (subconjunto usado) y
   `Result<T> = Result<T, Errno>`. `From<KvError> for Errno` es total para las
   60 variantes neutrales: p. ej. `NotFound -> ENOENT`, `InvalidArgument ->
   EINVAL`, `NotSupported -> ENOSYS`, `OperationNotSupported -> EOPNOTSUPP`,
   `Io | Corrupted -> EIO`. `From<Errno> for KvError` conserva la ida y vuelta
   de las variantes usadas por el kernel (`EPERM`..`EHOSTUNREACH` del conjunto
   de pruebas), mapea `EPFNOSUPPORT -> ProtocolNotSupported` y
   `ENOTBLK -> InvalidArgument`, y hace caer el resto de `errno`
   Linux-específicos a `KvError::Io` de forma documentada. `ErrnoExt` expone
   `as_errno()` y `result()` convierte un `KvResult<T>` en `Result<T>`.
4. **Personalidad Linux (`personality.rs`).** `LinuxSyscallHandler` es
   `fn(u64, u64, u64, u64, u64, u64, u64) -> i64` (número + seis argumentos +
   retorno en `rax`). `LinuxPersonality` es `Copy`, guarda solo el puntero a
   función y ofrece `new(handler)`, `descriptor()`, `error_value(KvError) ->
   i64` y la implementación de `AbiPersonality`. Su descriptor es estático:
   `id = AbiId::LINUX`, `abi_major = 1`, `abi_minor = 0`,
   `runtime_major = 6`, `runtime_minor = 0`, capacidades
   `ABI_CAP_LINUX_COMPAT | ABI_CAP_HANDLE_TRANSFER | ABI_CAP_COEXISTENT`,
   nombre `"linux"`. `error_value` convierte el error neutral con `Errno::from`
   y devuelve `Errno::as_i64()` (`-errno`). `dispatch` reenvía los registros
   crudos al handler sin asignar memoria ni bloquear.
5. **Capabilities (`caps.rs`).** `CAP_LAST_CAP=40`, `CAP_*` con nombres y
   valores Linux (0..=40), `LINUX_CAPABILITY_VERSION_1/2/3` y
   `capability_data_entries()` (1 entrada para v1, 2 para v2/v3).
   `CapUserHeader` (8 bytes: `version` en 0, `pid` en 4) y `CapUserData`
   (12 bytes: `effective`/`permitted`/`inheritable` en 0/4/8) son los layouts
   de `capget`/`capset`.
6. **Flags Linux-only (`flags.rs`).** `MapFlags` (`SHARED`, `PRIVATE`,
   `FIXED`, `ANONYMOUS`, `DENYWRITE`, `EXECUTABLE`, `LOCKED`, `NORESERVE`,
   `POPULATE`, `NONBLOCK`, `STACK`, `HUGETLB`, `SYNC`, `FIXED_NOREPLACE`),
   `ProtFlags` (`NONE`/`READ`/`WRITE`/`EXEC` y crecimiento),
   `CloneFlags` (`VM`, `FS`, `FILES`, `SIGHAND`, `PIDFD`, `PTRACE`, `VFORK`,
   `PARENT`, `THREAD`, `NEWNS`, `NEWCGROUP`, `NEWUTS`, `NEWIPC`, `NEWUSER`,
   `NEWPID`, `NEWNET`, `NEWTIME`, `IO`, `CLEAR_SIGHAND`),
   `StatxMask` (`BASIC_STATS=0x7ff`, `BTIME`, `MNT_ID`, `DIOALIGN`,
   `MNT_ID_UNIQUE`), `EpollFlags` y `FutexFlags` (operaciones y bit
   `PRIVATE_FLAG`/`CLOCK_REALTIME`).
7. **Montaje Linux (`mount.rs`).** Reexporta `MOUNT_ATTR_RDONLY/NOSUID/NODEV/
   NOEXEC/ATIME/RELATIME/NOATIME/STRICTATIME/NODIRATIME/IDMAP/NOSYMFOLLOW`
   desde `kavrion_abi::mount`. Añade `FSOPEN_CLOEXEC=1`, `FSMOUNT_CLOEXEC=1`,
   `OPEN_TREE_CLONE=1`, `OPEN_TREE_CLOEXEC=0o2000000`, `AT_RECURSIVE=0x8000`,
   `AT_SYMLINK_NOFOLLOW=0x100`, `AT_EMPTY_PATH=0x1000`, `MOVE_MOUNT_*`
   (`F_SYMLINKS`, `F_AUTOMOUNTS`, `F_EMPTY_PATH`, `T_SYMLINKS`,
   `T_AUTOMOUNTS`, `T_EMPTY_PATH`, `SET_GROUP`, `BENEATH`), `MountAttr`
   (`repr(C)`, 32 bytes: `attr_set`/`attr_clr`/`propagation`/`userns_fd` en
   0/8/16/24) y `fsconfig` (`SET_FLAG=0`..`CMD_CREATE_EXCL=8`).
8. **Cuotas, seccomp, señales y sockets.**
   - `quota`: `USRQUOTA=0`, `GRPQUOTA=1`, `PRJQUOTA=2`, `MAXQUOTAS=3`,
     `SUBCMDMASK`/`SUBCMDSHIFT`, `Q_*`, `qcmd(cmd, type)`, `QIF_*` y `Dqblk`
     (`repr(C)`, 72 bytes, `dqb_valid` en 64).
   - `seccomp`: `seccomp/abi.rs` (siempre) define `AUDIT_ARCH_X86_64=0xC000_003E`,
     `BPF_MAXINSNS=4096`, `SECCOMP_SET_MODE_*`, `SECCOMP_FILTER_FLAG_*`,
     `SECCOMP_RET_*`, `SockFilter` (8 bytes), `SockFprog` (16 bytes) y
     `SeccompData` (64 bytes). `seccomp/engine.rs` (con `kernel-adapter`) aloja
     el motor BPF clásico por slot (`SeccompResult`, `decode_action`,
     `evaluate_syscall`, `install_filter`, `install_strict_filter`,
     `verify_filter`, `inherit`, `reset`, `reset_all`), la herencia fork/exec y
     TSYNC; los veredictos letales/trap usan `terminate_current_for_policy` y
     `force_policy_trap` de `kernel-services`. Antes vivía en
     `kernel-services`; ahora no hay estado ni BPF seccomp en servicios.
   - `signal`: `Signal=i32`, `SIGHUP=1`..`SIGSYS=31`, `SIGRTMIN=34`,
     `SIGRTMAX=64`, flags `action::*` (`SA_*`), `sig::*`, `sfd::*`
     (`CLOEXEC`/`NONBLOCK`), `sigev::*` y `SI_*`.
   - `socket`: `Ucred` (alias de `PeerCredentials`, 12 bytes) y `CmsgHdr`
     (`repr(C)`, 16 bytes: `cmsg_len` 0, `cmsg_level` 8, `cmsg_type` 12).
   - `statfs`: magias (`TMPFS_MAGIC`, `PROC_SUPER_MAGIC`, `EXT4_SUPER_MAGIC`,
     `OVERLAYFS_SUPER_MAGIC`, `RAMFS_MAGIC`, `SYSFS_MAGIC`, `V9FS_MAGIC`,
     `PIPEFS_MAGIC`, `SOCKFS_MAGIC`, `ANON_INODE_FS_MAGIC`,
     `DEVPTS_SUPER_MAGIC`) y bits `st::*`.
9. **Estructuras Linux (`structs.rs`).** Layouts `repr(C)` (salvo
   `EpollEvent`, `repr(C, packed)`) verificados contra x86_64: `Timeval`,
   `Stat` (144 bytes), `UtsName` (390), `OpenHow` (24), `XattrArgs` (16),
   `IoVec` (16), `WinSize` (8), `Termios` (36; `c_cc` en 17), `PollFd` (8),
   `Itimerspec` (32), `Itimerval` (32), `SigEvent` (64), `SignalfdSiginfo`
   (128), `Fsid` (8), `Statfs` (120), `SockaddrIn` (16), `SockaddrNl` (12),
   `SockaddrUn` (110), `Rlimit` (16), `StatxTimestamp` (16), `Statx` (256;
   `stx_mnt_id` en 0x90 y `__spare[13]` hasta 0x100), `EpollEvent` (12),
   `CloneArgs` (88; `SIZE_VER0=64`, `SIZE_VER1=80`, `SIZE_VER2=88`),
   `LinuxDirent` (cabecera 18, `d_name` flexible) y `LinuxDirent64` (cabecera
   19, `d_type` en 18).
10. **Syscalls Linux (`syscall.rs`).** `MAX_NR=466` y `nr::*` con los números
    x86_64 necesarios para L0-L3: base (`READ=0`..), ficheros/FS
    (`OPENAT=257`, `OPENAT2=437`, `NEWFSTATAT=262`, `STATX=332`,
    `SETXATTRAT=463`..`REMOVEXATTRAT=466`), procesos (`CLONE=56`, `CLONE3=435`,
    `WAIT4=61`), señales (`RT_SIGACTION=13`, `SIGNALFD4=289`), tiempo
    (`CLOCK_GETTIME=228`, `TIMERFD_CREATE=283`), red (`SOCKET=41`..`SENDMMSG=307`),
    API nueva de montaje (`OPEN_TREE=428`..`FSPICK=433`, `MOUNT_SETATTR=442`),
    cuotas (`QUOTACTL_FD=443`), `IOPRIO_SET=251`/`IOPRIO_GET=252`, `BPF=321`,
    `SECCOMP=317`, etc. Incluye `inotify::*` (máscaras/flags),
    `ioprio::*` (word `class << 13 | data`, clases `NONE`/`RT`/`BE`/`IDLE`,
    niveles `0..=7`, `prio_value`/`prio_class`/`prio_data`) y `waitid::*`
    (`P_*`, `W*`, `CLD_*`).
11. **Tiempo (`time.rs`).** Reexporta `CLOCK_REALTIME=0`..`CLOCK_BOOTTIME=7`,
    `USEC_PER_SEC`, `NSEC_PER_SEC`, `NSEC_PER_SEC_U64` y los tipos de tiempo de
    `kavrion-abi`; define `tfd::*` (`CLOEXEC`, `NONBLOCK`, `TIMER_ABSTIME`,
    `TIMER_CANCEL_ON_SET`). El dispatcher (`dispatch/time.rs`) es un adaptador
    fino sobre `kernel_services::timer` y `timer::posix`; conserva
    `nanosleep`/`clock_nanosleep` y `timerfd`/`settimeofday` como glue propia.
12. **Coexistencia multi-ABI.** `LinuxPersonality` convive con
    `NativePersonality`: el registro estático y el enrutado por `AbiId` viven
    en `repos/kernel/src/abi.rs`, con `NATIVE_PERSONALITY` siempre y
    `LINUX_PERSONALITY` solo bajo `#[cfg(feature = "abi-linux")]`. El perfil
    Arch-compat (feature `abi-linux`) asigna `AbiId::LINUX` a PID 1 y sus
    procesos; el build native-only usa `src/native.rs` y el default de tareas de
    `kernel-services` es `AbiId::NATIVE`. Una personalidad no llama a otra: el
    adaptador Linux despacha a `dispatch/` y devuelve `-errno`; el nativo
    despacha a KNA-1 y devuelve estados `KvError::as_status()`.
13. **Adaptador kernel (`dispatch/`).** El antiguo `kernel/src/syscall/` vive
    aquí bajo la feature `kernel-adapter`. Usa directamente las APIs neutrales
    de `kernel-services`: `user_mem` (con `dispatch/user.rs` como wrapper que
    devuelve `Errno`), `console_io`, `timer`/`timer::posix`, `poll_support`,
    `select`, `sysvipc`, `process::{limits,prctl,priority}`, `init`,
    `process::result` (result encoder) y `process::policy`. Se eliminaron las
    tablas duplicadas de consola, timers reales/POSIX, calibración de tick,
    scan poll/epoll, select, SysV IPC, límites, prctl y prioridades. Se añadió
    `install_kernel_hooks()` (llamado desde `kernel/src/init.rs` en el perfil
    compat), que instala `encode_linux_result`, hooks de política seccomp
    (`crate::seccomp::reset`/`inherit`), `waitid_writer`, `wait_status_writer`,
    `signal_wait_writer`, codecs de signalfd e inotify y hooks de
    `signal_frame::install_signal_frame_hooks()`. `encode_linux_result` traduce
    estados neutrales `KvError::as_status()` a `-errno` solo para
    `AbiId::LINUX`; `dispatch/signal.rs` traduce señales y flags
    (`service_signal`/`linux_signal`, `translate_sa_flags`/
    `translate_sa_flags_to_linux`), reconstruye el `sigaction` Linux en
    `oldact` y usa booleanos en `signalfd4` y timers POSIX neutrales;
    `dispatch/process.rs` serializa `siginfo_t` de 128 bytes de `waitid` y el
    wait status de `wait4`; `dispatch/inotify.rs` traduce `IN_*` ↔
    `NotifyMask` y serializa `struct inotify_event`; `dispatch/time.rs` traduce
    `abi_linux::time::tfd::*`; `dispatch/net.rs` convierte
    `NetSocket::take_error()` a errno positivo en `SO_ERROR`.
14. **Frame de señal y tests de layout.** `src/signal_frame.rs` (con
    `kernel-adapter`) implementa el wire Linux x86_64 de `rt_sigframe`,
    `siginfo_t`, `ucontext_t`, `handler_frame`, `sigreturn`, validación canónica
    ring3 y altstack; los tests de layout se movieron desde `kernel-services` a
    este módulo. Los servicios (`signals::deliver`/`sigreturn`) validan y
    delegan en los hooks; sus tests usan un hook fake neutral.
15. **Compatibilidad Linux add-only.** Los valores de UAPI Linux no se
    renumeran ni se cambian; cualquier extensión se añade con test canónico de
    valor/tamaño/offset.

## 4. Interfaz pública

```rust
pub use convert::ErrnoExt;
pub use errno::{Errno, Result};
pub use personality::{LinuxPersonality, LinuxSyscallHandler};
pub use structs::CloneArgs;
pub use types::{Gid, Ino, Mode, Off, Pid, Size, SyscallResult, Uid};

pub enum Errno { EPERM = 1, ENOENT = 2, /* ... */ }
impl Errno {
    pub const fn as_i32(self) -> i32;
    pub const fn as_i64(self) -> i64;
    pub const fn from_i32(value: i32) -> Option<Self>;
}

impl From<kavrion_abi::KvError> for Errno { /* ... */ }
impl From<Errno> for kavrion_abi::KvError { /* ... */ }
pub trait ErrnoExt { fn as_errno(self) -> Errno; }
pub fn result<T>(value: kavrion_abi::KvResult<T>) -> Result<T>;

pub type LinuxSyscallHandler =
    fn(u64, u64, u64, u64, u64, u64, u64) -> i64;

pub struct LinuxPersonality { /* handler */ }
impl LinuxPersonality {
    pub const fn new(handler: LinuxSyscallHandler) -> Self;
    pub const fn descriptor() -> kavrion_abi::AbiDescriptor;
    pub fn error_value(error: kavrion_abi::KvError) -> i64;
}
impl kavrion_abi::AbiPersonality for LinuxPersonality { /* ... */ }
```

## 5. Niveles cubiertos

| Nivel | Userland objetivo | Estado |
|---|---|---|
| L0 | base busybox | números y estructuras definidos |
| L1 | glibc/bash | números y estructuras definidos |
| L2 | pacman/red | mayoría definidos; red y sockets en `syscall`/`socket` |
| L3 | systemd | números clave definidos; compatibilidad Arch/systemd en uso |
| L4 | DRM/input | ioctls aparte, fuera de este crate (futuro `kernel-gfx`) |

## 6. Testing

- `cargo test -p abi-linux --offline -- --test-threads=1` en host: **404
  tests** con `kernel-adapter` (49 de contrato + 336 del dispatcher + 9 del
  motor seccomp + 10 de `signal_frame`; los 2 de `seccomp::abi` ya están en los
  49).
- `cargo test -p abi-linux --no-default-features --offline`: **49 tests** del
  contrato standalone (sin `kernel-services`, incluidos `seccomp::abi` 2).
- Reparto del contrato: `caps` 3, `convert` 2, `errno` 2, `flags` 5,
  `identity` 1, `mount` 2, `personality` 2, `quota` 2, `seccomp::abi` 2,
  `signal` 2, `socket` 1, `statfs` 2, `structs` 18, `syscall` 2, `time` 1,
  `types` 2. Con `kernel-adapter` se añaden 336 tests de `dispatch`, 9 de
  `seccomp::tests` y 10 de `signal_frame::tests`. El dispatcher cubre `fs`,
  `process`, `net`, `poll/epoll`, `select`, `time`, `sysvipc`, `signal`,
  `inotify`, `xattr`, `futex`, `misc`, `io`, `caps`, `cred`, `clone3`,
  `misc_extra`, etc.
- Se comprueban valores Linux de errno/capabilities/syscalls/señales,
  ida/vuelta y valores de `convert`, descriptor y enrutado de personalidad,
  unión de flags, layouts `size_of`/`align_of`/`offset_of` de estructuras
  (incluidos `SignalfdSiginfo`, `UtsName`, `SigEvent`, `SockaddrIn`),
  layouts de `mount_attr`/`Dqblk`/seccomp, el codec `signal_frame` (layout,
  ring3, altstack, hooks), el motor seccomp (verifier, intérprete, acciones,
  herencia, TSYNC, no_new_privs), consistencia con tipos/bits neutrales y los
  flujos reales del dispatcher sobre los servicios neutrales.
- Compilación bare-metal:
  `cargo check -p abi-linux --target x86_64-unknown-none --offline`.
- Las pruebas del dispatcher activan la feature `test-support` de
  `kernel-services` (dev-dependency con `features = ["test-support"]`) para
  acceder a sus helpers de test (`process::test_support`, `vfs::TEST_LOCK`,
  etc.) sin afectar al build normal; `lib.rs` hace `pub use kernel_services`.

## 7. Fases, límites y deuda

1. **Fase 1 (completada)**: separación de `abi-linux`, contrato Linux movido,
   `convert`, `personality`, reexportación de tipos neutrales y 49 tests de
   host.
2. **Fase 2 (completada)**: dispatcher movido a `src/dispatch/` (62 archivos)
   como adaptador fino sobre `kernel-services` (procesos, VFS, fd, red,
   consola, timers, poll/select, SysV IPC, prctl/prioridades/límites, init),
   feature `kernel-adapter` default y desactivable para userland; se movieron
   aquí `seccomp/` (motor) y `signal_frame.rs` (codec), y se instalan hooks ABI
   neutrales con `install_kernel_hooks()`; `kernel-user` usa
   `default-features = false` (solo contrato); `kernel` la declara opcional y
   el default native-only no la enlaza.
3. **Fase 3 (en curso)**: completar los tipos/constantes Linux pendientes y la
   deuda de superficies de servicio/protocolo: `/proc`, `/sys`, cgroup2 y sus
   backends; netlink y `net/netlink_socket`; DRM/input/console termios e ioctls
   UAPI; structs POSIX/Linux compartidos (`Termios`, `WinSize`, `Timeval`,
   `Itimerval`, `Itimerspec`, `Rlimit`) en `kavrion-abi`; y loader
   ELF/auxv/platform Linux en servicios. Las tablas wire 9P2002.L/netlink
   (`linux_errno`, `wire_error`/`map_wire_error`) son codecs de protocolo, no
   frames ABI de userspace.
4. **Fase 4 (paquete base presente)**: manifiesto `abi-linux.toml` (schema 1,
   `default=false`) y `PKGBUILD` de `kavrion-abi-linux` ya existen; el perfil
   Arch-compat activa la feature `abi-linux` (por ejemplo `xtask uefi` compila
   con `--features uefi,abi-linux`) y el build native-only no la enlaza. Quedan
   pendientes la firma/verificación del adaptador (`signed=false`), sincronizar
   el bloque `conformance` del manifiesto con 404/49 y la activación modular
   completa por perfiles.

Deuda y límites:

- Faltan `Rusage`, `SigAction` y `SigSet` (`OPENAT2`, `OpenHow`, `Itimerval` y
  los flags `RESOLVE_*` de `openat2` ya están en `dispatch/fs_extra`;
  `EpollFlags`/`FutexFlags` se revisan al implementar cada syscall).
- `Errno::from_i32` es parcial (solo el subconjunto usado) y
  `From<Errno> for KvError` colapsa variantes Linux-específicas a `KvError::Io`
  y `Corrupted` comparte `EIO` con `Io`; es una limitación aceptada para la
  frontera.
- El build por defecto de `kernel` es native-only (`AbiId::NATIVE` en
  `kernel-services`); solo el perfil Arch-compat con `--features abi-linux`
  registra `LinuxPersonality`, instala los hooks y fija PID 1 a `AbiId::LINUX`.
  El dispatcher nativo KNA-1 sigue siendo mínimo (`VERSION`, `TASK_SELF`,
  `YIELD`, `EXIT`).
- Los tests del dispatcher usan la feature `test-support` de `kernel-services` y
  `lib.rs` reexporta `kernel_services` bajo `kernel-adapter`;
  `repos/kernel/src/abi.rs` apunta a `abi_linux::dispatch::dispatch` y
  `dispatch_current` enruta con match directo por `AbiId`.
- No hay conformidad automática contra headers de Linux ni versión de crate
  expuesta en `/proc`; la identidad sale de `identity` combinada con las
  constantes neutrales.
- El perfil Arch-compat mantiene la compatibilidad operativa con systemd 263,
  NetworkManager, Wayland genérico, Hyprland/Quickshell (E2E opcional) y
  `xpm`/`xpkg`; no se debe acoplar código de compositor al kernel.
