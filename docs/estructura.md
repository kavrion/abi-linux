# abi-linux — estructura

Referencia de organización del crate `abi-linux` en `repos/abi-linux`: qué hay
en `src/`, qué responsabilidad tiene cada archivo, dónde va el código nuevo y
qué no debe entrar en el repo.

## 1. Vista general

```text
repos/abi-linux/
├── Cargo.toml            # kavrion-abi siempre; kernel-core/kernel-services opcionales (feature kernel-adapter)
├── abi-linux.toml        # manifiesto instalable schema 1 (default=false, runtime arch/systemd/hyprland/xpm)
├── PKGBUILD              # paquete kavrion-abi-linux (provides abi-linux, depends kavrion-kernel)
├── README.md
├── LICENSE / NOTICE
├── rust-toolchain.toml
├── docs/
│   ├── README.md
│   ├── contrato.md
│   ├── estado.md
│   ├── estructura.md
│   ├── licencia.md
│   ├── tecnica.md
│   └── uso.md
└── src/
    ├── lib.rs
    ├── caps.rs
    ├── convert.rs
    ├── errno.rs
    ├── flags.rs
    ├── identity.rs
    ├── linux_entry.rs    # layout x86_64 Linux, FMASK, hook int 0x80 y política W^X (kernel-adapter)
    ├── linux_views/      # vistas virtuales Linux instaladas por hooks (kernel-adapter):
    │                     # proc/, sysfs/, cgroup2/, devfs/, devpts/, kmsg.rs, uapi.rs
    ├── mount.rs
    ├── personality.rs
    ├── quota.rs
    ├── seccomp/          # mod.rs, abi.rs (contrato), engine.rs y tests.rs (kernel-adapter)
    ├── security_uapi/    # file caps/securebits/exec privilege (feature kernel-adapter)
    ├── signal.rs
    ├── signal_frame.rs   # codec Linux del frame de señal (feature kernel-adapter)
    ├── socket.rs
    ├── statfs.rs
    ├── structs.rs
    ├── syscall.rs
    ├── time.rs
    ├── types.rs
    ├── user_runtime/     # runtime Linux opcional: rt.rs, io.rs, init.rs (feature user-runtime)
    └── dispatch/         # adaptador kernel Linux (feature kernel-adapter)
```

No hay carpeta `tests/`: los tests de host viven dentro de cada módulo en
`#[cfg(test)] mod tests`. `dispatch/`, `signal_frame.rs` y `seccomp/engine.rs`
solo se compilan con la feature `kernel-adapter` (default para tests/kernel;
desactivable con `default-features = false` para userland); `seccomp/abi.rs`
compila siempre. Los tests del dispatcher activan la feature `test-support` de
`kernel-services` (dev-dependency con `features = ["test-support"]`) para
exponer `process::test_support`, `vfs::TEST_LOCK`, etc., y `lib.rs` hace
`pub use kernel_services` bajo `kernel-adapter`.

## 2. Responsabilidad por archivo

| Archivo | Líneas | Responsabilidad | API principal |
|---|---:|---|---|
| `lib.rs` | 60 | Declara módulos, aplica `no_std`/`forbid(unsafe_code)` fuera de tests, gatea `dispatch`, `signal_frame` y el motor seccomp con `kernel-adapter`, reexporta `kernel_services` con la feature y reexporta la superficie base. | `ErrnoExt`, `Errno`, `Result`, `LinuxPersonality`, `LinuxSyscallHandler`, `CloneArgs`, `Gid`, `Ino`, `Mode`, `Off`, `Pid`, `Size`, `SyscallResult`, `Uid`, `kernel_services`. |
| `dispatch/` | 138 archivos `.rs` | Adaptador kernel Linux movido del antiguo `kernel/src/syscall/`: handlers sobre `kernel-services`, wrappers `Errno` (`dispatch/user.rs`), completions de sleep/pending, codecs Linux (`waitid`/`wait4`, signalfd, inotify, timerfd, señales, poll/select y SysV IPC) e instalación de hooks. Aloja toda la uAPI y política Linux extraída: red (`net/{sockopt_uapi,cmsg,unix_addr,netlink_uapi,netlink/{wire,generic,uevent,route/**}}`, mapeo rtnetlink en `netlink/route/linux.rs`, codecs de ruta en `route/{wire,route_wire}.rs` y `net.rs` con `pending_address_writer`), input/DRM/consola (`io/{input,input/{uapi,hid,firmware},drm/{uapi,ioctl_numbers,convert,gem,kms,props,atomic,syncobj,wire,user,master},console}.rs` y `io.rs` con `BLK*`/`fd_block_device` y `dispatch/io/loop_device.rs` con los 15 ioctls loop/configuración Linux), proceso/exec/rlimit/credenciales (`process/{priority,rlimit,exec/{linux_elf,auxv}}`, `exec_format.rs`, `process.rs` con wait status y `cred.rs` con `CredentialTransitions`), montajes/FS (`fs/{mount,mount_api,fd_seals,meta,mutate,io}.rs`, `mount_api.rs`, `namespace.rs`; layout raíz Linux, montajes virtuales, cgroup, autorizaciones, nodo socket, `FsContextHook`, tmpfs `mode=1777`, `F_SEAL_*`, `encode_linux_dev` y `dev_t` neutral), `misc.rs` (`EFD_*`/`EventfdFlags`), `net/ping_group_range.rs` y `io/loop_device.rs`, `poll.rs`/`select.rs` (layouts Linux, límite 1024 y rutas especiales), `sysvipc/{uapi,message,semaphore}.rs` y `time/{itimer,posix}.rs`. | `dispatch()`, `install_result_encoder()`, `install_kernel_hooks()`, `io::install_device_policy()` y módulos `fs`, `process`, `net`, `io`, `poll`, `select`, `time`, `sysvipc`, `signal`, `xattr`, `futex`, `inotify`, `namespace`, `cred`, `misc`, `user`, etc. |
| `dispatch/process/exec/` | 4 archivos, 821 en total | Formato de ejecución Linux x86_64 instalado por hooks en `kernel-services`: `linux_elf.rs` posee el parseo/validación ELF64, `PT_INTERP`/límite de path, prefijo de ficheros grandes y rechazo W^X de `PT_LOAD`; `auxv.rs` define el perfil `AT_*`/HWCAP/CLKTCK; `mod.rs` instala hooks, política W+X de mapeo anónimo privado, prioridad CFS y umask `0o022`; tests de layout/interpreter/auxv. El neutral `dynamic::plan_main_image` permanece en services. | `install_hooks()`, `FORMAT`, `parse_image`, `required_prefix_bytes`, `profile`. |
| `dispatch/process/priority.rs` | 120 | Tabla CFS Linux y mapeo `nice` (-20..=19) sobre los niveles neutrales; instala `set_priority_weight_hook`. | `nice_for_pid`, `set_nice_for_pid`, `install_hooks` (internos). |
| `dispatch/fs/fd_seals.rs` | 93 | Codec Linux `F_SEAL_*` ↔ `SealSet`/`SealCodec` para el servicio neutral de descriptors. | `install_hooks` (interno). |
| `dispatch/fs/mount.rs` | 611 | Decodificación Linux de `mount`/`umount2`/`mount_setattr` y hooks de layout raíz, montajes virtuales `proc`/`sysfs`/`devpts`/`cgroup2`, cleanup cgroup, autorizaciones `mount`/`mknod`/capability, modo de nodo socket, `FsContextHook` e inyección de `mode=1777` en tmpfs cuando falta `mode=`. | `sys_mount`, `sys_umount2`, `install_hooks` (parcial). |
| `dispatch/io/` | 1502 (`io.rs`), `drm/master.rs` 155, `input/uapi.rs` 98 | `io.rs` resuelve `read`/`write`/`ioctl`/`fcntl` y los ioctls `BLK*` sobre `fd_block_device`; `io/drm/master.rs` conserva master/auth/VT y permisos de render node; `io/input/uapi.rs` define `input_event`/`input_absinfo`, `EV_*` y ioctls `EVIOC*`; `io::install_device_policy()` instala nodos input 13/64, firmware, DRM 226/0/128 y hooks de lifecycle/VT. | `sys_read`, `sys_write`, `sys_ioctl`, `install_device_policy` y módulos `console`, `drm`, `input`, `klog`. |
| `dispatch/net/netlink/route/linux.rs` | 461 | Mapeo único entre los números/wire Linux (`AF_*`, `ARPHRD_*`, `IFF_*`, `IF_OPER_*`, `RT_SCOPE_*`, `RTPROT_*`, `RTN_*`, `RT_TABLE_*`, `NUD_*`) y el modelo neutral de rutas; `route/wire.rs` y `route/route_wire.rs` son los codecs de mensajes rtnetlink. | `family_to_wire`/`_from_wire`, `link_flags_*`, `operstate_*`, `scope_*`, `protocol_*`, `table_*`, `neighbor_state_*`, `request_kind_*`, `kind_*` (internos). |
| `dispatch/net.rs` | 5074 | Syscalls de sockets IPv4/UNIX/netlink y codecs de `sockaddr`; instala hooks de netlink y el `pending_address_writer` para completar `sockaddr_un`/`sockaddr_in` diferidos. | `sys_socket`, `sys_bind`, `sys_connect`, `sys_sendmsg`, `sys_recvmsg`, `sys_setsockopt`, `install_hooks`. |
| `dispatch/cred.rs` | 762 | Implementa `CredentialTransitions` con reglas POSIX/Linux de `setuid`/`setgid`/`setreuid`/`setresuid`/`setfsuid` y fixups de capabilities. | `CredentialTransitions` (interno). |
| `linux_views/sysfs/uevent.rs` | 147 | Parser Linux de escrituras sintéticas `uevent` (`add`/`remove`/`change`/`move`/`online`/`offline`/`bind`/`unbind`, UUID y `KEY=VALUE`); `kernel-fs` solo conserva modelo neutral y hook `emit`. | `parse`, `ParsedWrite`, `ALL_ACTIONS` (internos). |
| `caps.rs` | 180 | Capabilities Linux x86_64, versiones de `capget`/`capset` y layouts de usuario. | `CAP_LAST_CAP`, `CAP_*`, `LINUX_CAPABILITY_VERSION_1/2/3`, `capability_data_entries`, `CapUserHeader`, `CapUserData`. |
| `convert.rs` | 317 | Puente auditado entre `KvError` y `Errno`. | `From<KvError> for Errno`, `From<Errno> for KvError`, `ErrnoExt`, `result`. |
| `errno.rs` | 223 | Números de error Linux x86_64 y conversiones enteras. | `Errno` (`repr(i32)`), `Result`, `as_i32`, `as_i64`, `from_i32`. |
| `flags.rs` | 248 | Flags Linux-only y reexportación de los neutrales. | `OpenFlags`/`AccessMode`/`xattr`/`XATTR_*` (reexport), `MapFlags`, `ProtFlags`, `CloneFlags`, `StatxMask`, `EpollFlags`, `FutexFlags`. |
| `identity.rs` | 30 | Identidad Linux: reexporta la de producto y fija `SYSNAME`. | `SYSNAME`, `PRODUCT`, `PRODUCT_VERSION`, `RELEASE`, `VERSION`, `MACHINE`, `VERSION_LINE`, `OS_RELEASE`, `VERSION_SYSCTL`. |
| `linux_entry.rs` (feature `kernel-adapter`) | 151 | Instala la política de entrada Linux en `kernel-core`: `SyscallEntryLayout` (`rax`/`rdi,rsi,rdx,r10,r8,r9`/`rax`, `FMASK=0x257fd5`), hook `int 0x80` y `WriteExecutePolicy::AllowUser` (única instalación de `AllowUser`; el default de core es `Strict`). | `LINUX_FMASK`, `LINUX_ENTRY_LAYOUT`, `install`, `uninstall`, `dispatch_int80`. |
| `linux_views/` (feature `kernel-adapter`) | `proc/` + `sysfs/` + `cgroup2/` + `devfs/` + `devpts/` + `kmsg.rs` + `uapi.rs` | Vistas virtuales Linux instaladas en los contenedores neutrales de `kernel-fs` mediante hooks (`set_root_hook`, catálogo devfs, convenciones devpts): árbol y formateadores de `/proc` y `/proc/sys`, catálogo/atributos/uevent de `/sys` (input/net/drm_connectors/vt), parser Linux de `uevent` en `sysfs/uevent.rs`, controladores y estado de cgroup2, catálogo fijo de `/dev` (nodos, modos, mayores/menores, TPM, enlaces estándar), driver y numeración de `devpts` usando `device_number` neutral como `encode_rdev`, `/dev/kmsg` (formato 1:11), `/proc/kmsg` y constantes uAPI (`TASK_COMM_LEN`, `PID_MAX`, mayores, rutas, `encode_dev`/`decode_dev`). Conserva los tests de conformidad de formato/layout de las vistas (130+ movidos de fs/servicios). | `install()`, `uninstall()`, `proc::{ProcBackend, ProcProcess, ProcFdInfo, ProcIdentity, set_proc_identity, set_task_comm_limit, set_pid_max, ...}`, `sysfs::{SysFs, uevent}`, `cgroup2::{Cgroup2Fs, Cgroup2Mount, CgroupHandle, CONTROLLERS}`, `devfs::{install, install_catalog, STATIC_LINKS}`, `devpts::{DevPtsFs, ptmx_device_numbers, slave_device_numbers}`, `kmsg::install`, `uapi::*`. |
| `security_uapi/` (feature `kernel-adapter`) | 4 archivos | File caps `security.capability`/`VFS_CAP_*`, securebits y transformación de privilegios en exec; registra `ExecPolicyHook`/`FilePrivilegeReader` y `PrivilegePolicy` en servicios. | `install_hooks()`, `file_caps`, `securebits`. |
| `mount.rs` | 102 | API nueva de montaje Linux y alias `MOUNT_ATTR_*`. | `MOUNT_ATTR_*`, `FSOPEN_CLOEXEC`, `FSMOUNT_CLOEXEC`, `OPEN_TREE_*`, `AT_*`, `MountAttr`, `MOVE_MOUNT_*`, `fsconfig::*`. |
| `personality.rs` | 93 | Adaptador `AbiPersonality` para la personalidad Linux. | `LinuxSyscallHandler`, `LinuxPersonality` (`new`, `descriptor`, `error_value`, `dispatch`). |
| `quota.rs` | 113 | ABI de cuotas Linux (`quotactl_fd`, `dqblk`). | `USRQUOTA`/`GRPQUOTA`/`PRJQUOTA`/`MAXQUOTAS`, `qcmd`, `Q_*`, `QIF_*`, `Dqblk` (72 bytes). |
| `seccomp/` | 4 archivos, 1041 en total | ABI de `seccomp(2)` en `abi.rs` (siempre) y motor BPF clásico por slot en `engine.rs` (con `kernel-adapter`); `tests.rs` cubre 9 tests de motor. `mod.rs` reexporta contrato y, bajo `kernel-adapter`, la API del motor. | `AUDIT_ARCH_X86_64`, `BPF_MAXINSNS`, `SECCOMP_*`, `SockFilter`, `SockFprog`, `SeccompData`, `SeccompResult`, `decode_action`, `evaluate_syscall`, `install_filter`, `install_strict_filter`, `verify_filter`, `inherit`, `reset`, `reset_all`. |
| `signal.rs` | 110 | Señales y flags de `sigaction`/`sigprocmask`/`signalfd`/`sigevent`; en `dispatch/signal.rs` se traduce con `service_signal`/`linux_signal` y `translate_sa_flags*`. | `Signal`, `SIG*`, módulos `action`, `sig`, `sfd`, `sigev`, `SI_*`. |
| `signal_frame.rs` | 677 | Codec Linux x86_64 del frame de señal (feature `kernel-adapter`): `rt_sigframe`, `siginfo_t`, `ucontext_t`, `handler_frame`, `sigreturn`, validación canónica ring3 y altstack. | `install_signal_frame_hooks()`, `deliver`, `sigreturn` (internos del codec). |
| `socket.rs` | 40 | Credenciales y cabecera de mensajes de control de sockets. | `Ucred` (alias de `PeerCredentials`), `CmsgHdr`. |
| `statfs.rs` | 91 | Magias de filesystem y bits de `f_flags`. | `*_MAGIC`, módulo `st`. |
| `structs.rs` | 671 | Estructuras `repr(C)` que cruzan la syscall Linux x86_64; reexporta `Timespec` y define localmente todos los layouts POSIX/Linux movidos desde neutral. | `Timespec` (reexport); `Timeval`, `Rlimit`, `Itimerspec`, `Itimerval`, `Termios`, `WinSize`, `SignalfdSiginfo`, `UtsName`, `SigEvent`, `SockaddrIn`, `Stat`, `OpenHow`, `XattrArgs`, `IoVec`, `PollFd`, `Fsid`, `Statfs`, `SockaddrNl`, `SockaddrUn`, `StatxTimestamp`, `Statx`, `EpollEvent`, `CloneArgs`, `LinuxDirent`, `LinuxDirent64`, `Ucred`, `CmsgHdr`. |
| `syscall.rs` | 473 | Números de syscall Linux x86_64 y constantes de dominios asociados. | `MAX_NR=466`, `nr::*`, `inotify::*`, `ioprio::*`, `waitid::*`. |
| `time.rs` | 34 | Relojes, flags de timerfd y reexport de `kavrion_abi::time` y de `structs`. | `CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC_U64`, `tfd::*`, `Timespec`, `Timeval`, `Itimerspec`, `Itimerval`. |
| `types.rs` | 82 | Reexporta escalares neutrales y añade constantes de argumentos Linux y `SEEK_DATA`/`SEEK_HOLE`. | `Pid`..`ClockId`, `seek` (módulo Linux con `SET`/`CUR`/`END` neutrales y `DATA`/`HOLE`), `SyscallResult`, `STD*_FILENO`, módulos `at`, `wait`, `rename`. |
| `user_runtime/` (feature `user-runtime`) | 3 archivos | Runtime Linux opcional movido de `kernel-user`: wrappers `syscall` Linux, E/S y plan de init. | `rt::*` (`write`, `read`, `exit`, `getpid`, ...), `io::*`, `init::*`. |

`src/` suma 220 archivos `.rs` y unas 22500 líneas; `src/dispatch/` aporta 138
archivos (antiguo dispatcher Linux más la uAPI/políticas extraídas de
core/services/fs/net/gfx/drivers) y `seccomp/` suma 1041 líneas.

## 3. Mapa de módulos

```text
lib
├── caps
├── convert ─────> kavrion_abi (KvError, KvResult), errno (Errno)
├── errno
├── flags ───────> kavrion_abi::flags
├── identity ────> kavrion_abi::identity
├── mount ───────> kavrion_abi::mount
├── personality ─> kavrion_abi (AbiPersonality, AbiId...), errno (Errno)
├── quota
├── seccomp ─────> abi (siempre), engine (kernel-adapter) ─> kernel-services
├── signal
├── signal_frame ─> kernel_services::signals, user_mem (kernel-adapter)
├── socket ──────> kavrion_abi::types (PeerCredentials)
├── statfs
├── structs ─────> kavrion_abi::types (Timespec, ...), socket (Ucred, CmsgHdr)
├── syscall
├── time ────────> kavrion_abi::types, structs (Timeval)
└── types ───────> kavrion_abi::types, errno (Result)
```

El resto de módulos son independientes entre sí. `kavrion-abi` es la única
dependencia externa y no hay ciclos. `convert` y `personality` son la frontera
con el contrato neutral y con el registro del kernel.

## 4. Dónde añadir código

### Nueva syscall Linux

1. Añade la constante a `pub mod nr` en `syscall.rs` con el número exacto de
   Linux x86_64.
2. Mantén el orden numérico y no renumeres constantes existentes.
3. Si el número supera `MAX_NR`, actualízalo.
4. Añade una comprobación en el test `common_syscall_numbers` y, si la syscall
   introduce estructuras o flags, añádelos con sus tests.

### Nuevo errno o traducción

1. Añade la variante a `Errno` en `errno.rs` con su valor Linux; no reordenes
   ni renumere.
2. Si debe poder reconstruirse desde entero, amplía `from_i32` y su test.
3. Añade el brazo correspondiente en `From<KvError> for Errno` y decide
   explícitamente el mapeo inverso en `From<Errno> for KvError`; si es una
   variante Linux-específica sin equivalente neutral, cae a `KvError::Io` y se
   documenta.
4. Actualiza los tests de ida y vuelta de `convert.rs`.

### Nuevos flags Linux

Añade un newtype con la macro `flags!` en `flags.rs` o amplía uno existente con
el valor Linux exacto. Si el dominio ya es neutral (apertura, acceso, xattr), no
lo dupliques: reexpórtalo desde `kavrion_abi::flags`. Añade tests de
`bits`/`contains`/unión y, si aplica, de consistencia con el contrato neutral.

### Nueva estructura ABI Linux

1. Añade el struct a `structs.rs` con `#[repr(C)]` (o `#[repr(C, packed)]` si
   Linux lo exige) y los campos en el orden exacto de x86_64.
2. Usa `Default` si el kernel lo necesita; no añadas lógica.
3. Añade tests de `size_of`, `align_of` y `offset_of!` de los campos
   relevantes. Si hay array flexible, documenta el tamaño de cabecera y el
   offset del nombre como en `LinuxDirent`/`LinuxDirent64`.
4. Si el tipo ya es neutral (escalares, `Timespec`, `PeerCredentials`),
   reexpórtalo en lugar de crear otro.
5. Si la estructura es interna de un driver, no va aquí: pertenece a
   `kernel-drivers` o al crate que la use.

### Nueva personalidad o cambio de descriptor

`LinuxPersonality` es estática y sin estado; si cambia su descriptor o la
semántica de `error_value`, actualiza `personality.rs`, sus tests y la
documentación de `contrato.md`/`tecnica.md`. El registro y enrutado viven en
`repos/kernel/src/abi.rs`, no en este crate.

### Nuevos hooks ABI o codecs

- El estado de procesos/FD/VFS/red/consola/tiempos vive en `kernel-services`;
  cuando un servicio necesite un formato o política ABI, añade un hook neutral
  en `kernel-services` y regístralo desde `dispatch/mod.rs::install_kernel_hooks()`
  (result encoder, hooks de red y `pending_address_writer`,
  `io::install_device_policy()` para nodos input/firmware/DRM y lifecycle/VT,
  hooks de política seccomp `reset`/`inherit`, exec-formato
  `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook` —que además instala montaje,
  prioridad CFS y umask `0o022`—, `security_uapi`, `waitid`/`wait4`,
  signal-wait, signalfd, inotify, poll/select, SysV IPC y signal-frame) o desde
  `linux_views::install()` para vistas. Los layouts y políticas Linux de esos
  formatos se implementan aquí (`dispatch/*`, `signal_frame.rs`,
  `security_uapi/`, `linux_views/`), nunca en services. La regla W+X de VMA de
  exec se instala con `set_exec_map_policy`, los sellos con `set_seal_codec`,
  la autorización de mknod/mount con sus hooks, el layout raíz/montajes
  virtuales con `vfs::set_*_hook` y las transiciones de credenciales viven en
  `dispatch/cred.rs`.
- `seccomp/engine.rs` solo se compila con `kernel-adapter`; el contrato
  `seccomp/abi.rs` debe seguir compilando sin features. `signal_frame.rs` es
  `#[cfg(feature = "kernel-adapter")]`.
- Los tests de layout de frames/señales viven en `signal_frame.rs` y los de
  motor seccomp en `seccomp/tests.rs`; los servicios usan un hook fake neutral.

### Nuevos tests

- Unitarios en `#[cfg(test)] mod tests` al final del archivo afectado.
- Fijan valores canónicos de Linux x86_64 (números, tamaños, offsets), no solo
  comportamiento interno.
- No crees un directorio `tests/` en este repo. La conformidad contra headers de
  Linux y los e2e van en `repos/tests` o en un helper futuro.

## 5. Tests actuales

| Módulo | Tests | Cubre |
|---|---:|---|
| `caps` | 3 | Números Linux de capabilities y versiones; layouts de `CapUserHeader` y `CapUserData`. |
| `convert` | 2 | Ida y vuelta `Errno -> KvError -> Errno` de las variantes usadas y valores Linux de errores neutrales. |
| `errno` | 2 | Valores Linux y conversión `from_i32`. |
| `flags` | 5 | Unión/`contains`, acuerdo con flags neutrales, `CloneFlags`, `StatxMask` y xattr. |
| `identity` | 1 | `SYSNAME=Linux` compatible con la identidad Kavrion reexportada. |
| `mount` | 2 | Layout de `MountAttr` y correspondencia de bits `MOUNT_ATTR_*` con el contrato neutral. |
| `personality` | 2 | Descriptor Linux coexistente y no nativo; enrutado de registros y `error_value`. |
| `quota` | 2 | Comandos `QCMD`/`Q_*` y layout de `Dqblk` (72 bytes). |
| `seccomp` | 11 | 2 tests de contrato (`seccomp::abi`: constantes `SECCOMP_*` y layouts de `SockFilter`/`SockFprog`/`SeccompData`) + 9 del motor (`seccomp::tests`: verifier, intérprete, acciones, herencia fork/exec, TSYNC, no_new_privs, veredictos letales/trap). Los 2 de contrato están incluidos en los 60 standalone. |
| `signal` | 2 | Señales comunes y flags de `signalfd`. |
| `signal_frame` (feature `kernel-adapter`) | 10 | Layout de 22 palabras + restorer/magic/mask, `siginfo_t`/`ucontext_t`, `handler_frame`, `sigreturn`, validación canónica ring3, altstack, hooks y pila alta. |
| `socket` | 1 | Layout de `Ucred` (12 bytes) y `CmsgHdr` (16 bytes). |
| `statfs` | 2 | Magias de filesystem y bits de flags distintos. |
| `structs` | 18 | Tamaños, alineaciones y offsets de todos los structs, incluidos `OpenHow`, `XattrArgs`, `Itimerspec`/`Itimerval`, `SigEvent`, `SignalfdSiginfo`, `Sockaddr*`, `UtsName`, `Statfs`, `Statx`, `EpollEvent`, `dirent` y `CloneArgs` VER0/VER1/VER2. |
| `syscall` | 2 | Números de syscall comunes y encoding `ioprio`. |
| `time` | 1 | `Timespec::from_nanos` y `as_nanos` sobre el tipo neutral reexportado. |
| `types` | 2 | Transparencia de newtypes reexportados y constantes `AT_*`. |
| `lib` | 0 | Solo reexporta. |
| `dispatch` + tests movidos | incluidos en adaptador (820) | Syscalls y uAPI del adaptador kernel Linux (fs, process, net, io/DRM/input/console, poll/epoll, select, time, sysvipc, signal, inotify, xattr, futex, misc, namespace, cred), hooks de mount/device policy y tests movidos de servicios/fs/net/gfx, incluidos los de prioridad CFS, ELF64, `F_SEAL_*`, master/auth DRM y rtnetlink. `security_uapi` y `linux_views` también se incluyen aquí. |
| `linux_entry` / `user_runtime` | incluidos en el total | Política de entrada Linux (`AllowUser` único) y runtime Linux opcional. |
| **Total (default: `kernel-adapter` + `user-runtime`)** | **880** | Contrato (50) + adaptador (820: dispatcher, seccomp, `signal_frame`, `security_uapi`, `linux_views`, `linux_entry`, `user_runtime` y tests movidos). |
| **Total standalone (`--no-default-features`)** | **50** | Solo contrato Linux (incluye los 2 tests de `seccomp::abi`). |

Comandos:

```bash
source scripts/env.sh
cargo fmt -p abi-linux
cargo test -p abi-linux --offline -- --test-threads=1
cargo check -p abi-linux --no-default-features --offline
cargo check -p abi-linux --target x86_64-unknown-none --offline
```

## 6. Qué no debe entrar

- Primitivas neutrales de KNA-1 (`KvError`, `Handle`, `Rights`, `AbiId`,
  `OpenFlags`...): viven en `kavrion-abi`; aquí solo se modela Linux o se
  reexporta lo neutral.
- Servicios neutrales del kernel (tablas de procesos, VFS, fd, red, drivers,
  scheduler, motor seccomp, frame de señal o codecs de servicio): viven en
  `kernel-services`; aquí solo se mantiene el contrato Linux, el motor seccomp
  (`seccomp/`), el codec de frame (`signal_frame.rs`) y el adaptador de syscalls
  `dispatch/` sobre esos servicios.
- `unsafe`: `forbid(unsafe_code)` fuera de tests; los tests del dispatcher
  conservan `unsafe` puntual para mapear páginas de usuario de prueba.
- Dependencias: sin features solo `kavrion-abi`; con `kernel-adapter` se añaden
  `kernel-core` y `kernel-services` (y `pub use kernel_services`). La
  dev-dependency `kernel-services` activa `test-support` para tests. Sin `std`
  fuera de tests ni crates externos.
- Codecs de `errno` de protocolos de wire: netlink (`linux_errno`, mapeos
  rtnetlink en `dispatch/net/netlink/route/linux.rs` y codecs en
  `route/{wire,route_wire}.rs`, genetlink/uevent) vive en `dispatch/` de este
  crate y 9P2000.L (`wire_error`/`map_wire_error`) en `kernel-fs`
  (`repos/fs/src/ninep/wire.rs`); no son frames ABI de userspace. El modelo
  neutral de rutas queda en `kernel-net` (`network`/`netlink::route`) sin tablas
  wire; `kernel-fs` mantiene fallbacks neutrales vacíos en
  `sysfs/fallback.rs` y `devfs/catalog.rs`.
- Cambios incompatibles con Linux: renumerar syscalls/errores, reordenar campos
  o cambiar tamaños existentes. Si un layout evoluciona, se añade un tipo nuevo.

## 7. Límites de dependencia y tamaño

```text
abi-linux (contrato) -> kavrion-abi -> (nada)
abi-linux (feature kernel-adapter) -> kernel-core, kernel-services
kernel-services -> kavrion-abi, kernel-core, kernel-boot, kernel-fs, kernel-net,
                   kernel-drivers, kernel-gfx, kernel-libs
abi-native -> kavrion-abi                      # no depende de abi-linux
kernel -> abi-linux                            # opcional: feature `abi-linux`
kernel-user -> kavrion-abi (userland nativo KNA-1; runtime Linux en abi_linux::user_runtime)
```

- `kavrion-abi` no depende de `abi-linux`; `abi-native` tampoco.
- La feature `kernel-adapter` (default del crate) activa `kernel-core` y
  `kernel-services` y compila `dispatch/`. Desactivarla
  (`default-features = false`) deja solo el contrato Linux standalone para
  consumidores de biblioteca/kernel.
- `repos/kernel/src/abi.rs` registra `NativePersonality` siempre y
  `LinuxPersonality` solo con la feature `abi-linux`. La dependencia
  `abi-linux` de `kernel` es `optional = true`; el default (`abi-native`) es
  native-only y no la enlaza. El perfil Arch-compat activa la feature
  `abi-linux`; `repos/user` (`kernel-user`) es userland nativo KNA-1 sobre
  `kavrion-abi` y el runtime Linux está en `abi_linux::user_runtime`.
  El repo incluye el manifiesto `abi-linux.toml` (schema 1, `default=false`) y
  el `PKGBUILD` de `kavrion-abi-linux` (instala
  `/usr/lib/kavrion/abis/abi-linux/manifest.toml`).
- Sin dependencias circulares; el grafo de `Cargo.toml` manda.
- Límite blando de archivo: 600 líneas; duro: 800. `signal_frame.rs` (677) y
  `structs.rs` (671) superan el límite blando; `seccomp/engine.rs` (473) y
  `seccomp/tests.rs` (417) quedan por debajo. En `dispatch/` son grandes
  `net.rs` (5074), `io.rs` (1502), `process.rs` (1036), `misc.rs` (918),
  `cred.rs` (762), `fs/meta.rs` (782), `fs/mutate.rs` (697), `fs/mount.rs` (611)
  y `dispatch/tests.rs`, deuda de división por dominio. El contrato
  (`lib.rs`, `convert.rs`, `flags.rs`, `errno.rs`, `syscall.rs`) queda dentro
  del límite blando.
