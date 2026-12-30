# abi-linux — documentación

`docs/` es el portal de navegación de `abi-linux`, el crate opcional de la
personalidad Linux x86_64 de Kavrion. Contiene el contrato de userspace Linux
que antes vivía en el antiguo `kernel-abi` (errno, syscalls, flags, estructuras
`repr(C)`, capabilities, señales, sockets, montaje, cuotas, `seccomp`,
`statfs`, tiempos e identidad con `SYSNAME="Linux"`), el motor seccomp
(`src/seccomp/{mod,abi,engine,tests}.rs`) y el codec Linux del frame de señal
(`src/signal_frame.rs`: `rt_sigframe`, `siginfo_t`, `ucontext_t`,
`sigreturn`), `security_uapi/`, las vistas Linux `linux_views/` (`proc`,
`sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`, `uapi`), el runtime Linux
`user_runtime/` y el adaptador de kernel Linux `dispatch/` (136 archivos `.rs`,
movido desde el antiguo `kernel/src/syscall/`), que traduce los syscalls a los
servicios neutrales de `kernel-services`, instala sus hooks y devuelve `-errno`.
La pasada de extracción/neutralización de 2026-12-29 concentró además aquí las
políticas y codecs Linux que antes vivían en core/services/fs/net/gfx/drivers
(prioridad CFS, ELF64, `F_SEAL_*`, hooks de montaje y layout Linux, master/auth
DRM, mapeo rtnetlink, parser `uevent`, device numbers, credenciales, wait
status, eventfd, namespaces, ioctls `BLK*` y `pending_address_writer`).
`src/structs.rs` aloja todos los layouts POSIX/Linux movidos desde
neutral (`Timeval`, `Rlimit`, `Itimerval`, `Itimerspec`, `Termios`, `WinSize`,
`SignalfdSiginfo`, `UtsName`, `SigEvent`, `SockaddrIn`) y solo reexporta
`Timespec` y tipos neutrales que siguen en `kavrion_abi::types`.

El contrato Linux se traduce a `kavrion-abi` mediante `convert` y `personality`
(`AbiPersonality` con `AbiId::LINUX`). La feature `kernel-adapter` (default)
activa `kernel-core`/`kernel-services` (con `pub use kernel_services`) y
compila `dispatch/`, `signal_frame.rs` y el motor seccomp; para userland se usa
`default-features = false` y queda solo el contrato sobre `kavrion-abi`
(`seccomp::abi` incluido). `abi-native` no depende de `abi-linux`.
`repos/kernel` declara `abi-linux` como dependencia opcional y solo la activa
con la feature `abi-linux` (perfil Arch-compat); el build por defecto es
native-only. `repos/user` (`kernel-user`) es userland nativo KNA-1 sobre
`kavrion-abi`; el runtime Linux está en `abi_linux::user_runtime` (feature
`user-runtime`). El repo incluye además el manifiesto `abi-linux.toml`
(schema 1, `default = false`, `contract_tests=60`, `adapter_tests=820`) y el
`PKGBUILD` de `kavrion-abi-linux`. Esta
carpeta no sustituye al código ni a los tests: sirve para localizar rápido qué
documento explica cada decisión, qué archivo implementa cada pieza y qué test
fija el comportamiento.

## Cómo usar esta carpeta

| Necesitas | Empieza por | Después |
|---|---|---|
| Entender el contrato Linux y sus reglas | `contrato.md` | `tecnica.md` §3 y §4 |
| Saber qué está implementado y qué falta | `estado.md` | `tecnica.md` §7 |
| Ver un layout, un número o una traducción | `tecnica.md` §3 | `../src/convert.rs`, `../src/personality.rs`, `../src/structs.rs` |
| Añadir un errno, flag, struct o syscall Linux | `estructura.md` §4 | Tests del módulo afectado |
| Revisar coexistencia multi-ABI y compatibilidad | `tecnica.md` §3.12 y §5 | `../src/personality.rs`, `repos/kernel/src/abi.rs` |
| Saber qué falta o qué es deuda | `estado.md` | `tecnica.md` §7 |

Regla de lectura: este índice orienta; `contrato.md` resume la frontera pública
y sus reglas; `tecnica.md` define el contrato en detalle; `estructura.md`
explica el mapa físico. No dupliques aquí layouts completos ni el árbol de
archivos.

## Inventario de documentos

| Documento | Qué contiene | Cuándo usarlo | A quién sirve | Secciones clave |
|---|---|---|---|---|
| [`../README.md`](../README.md) | Índice del repositorio | Enlaces a las páginas de `docs/` | Primera lectura | Enlaces |
| [`contrato.md`](contrato.md) | Propósito, tabla de módulos, reglas y relación con `kavrion-abi`. | Para entender qué cubre la capa Linux y qué no se puede cambiar. | Implementador, reviewer, integrador. | Propósito, Contenido, Reglas |
| [`estado.md`](estado.md) | Estado del refactor (Fase 2), composición del kernel, deuda y fases. | Para saber qué está hecho y dónde están los pendientes. | Implementador y reviewer. | Estado actual, Deuda y límites, Próximos pasos |
| [`uso.md`](uso.md) | Comando de build, verificación y dependencia del workspace. | Para compilar y ejecutar la suite de host. | Implementador e integrador. | Build y tests, Workspace |
| [`licencia.md`](licencia.md) | Licencia doble y referencias del repo. | Antes de redistribuir o citar el crate. | Integrador y release. | Licencia, Referencias |
| [`tecnica.md`](tecnica.md) | Decisiones de diseño, traducción, personalidad, cobertura, testing y fases. | Para entender por qué un tipo, error o adaptador es así. | Implementador y reviewer. | §3 Decisiones, §4 Interfaz, §5 Niveles, §6 Testing, §7 Fases |
| [`estructura.md`](estructura.md) | Árbol de `src/`, responsabilidad por archivo, mapa de módulos, tests, dónde añadir código y límites. | Antes de crear un tipo, mover un módulo o revisar límites de dependencia. | Implementador e integrador. | §2 Responsabilidad, §4 Dónde añadir, §6 Qué no entra, §7 Límites |

No hay carpeta `tests/`, `benches/` ni `examples/` en este repo. Los tests de
host viven en `#[cfg(test)] mod tests` dentro de `src/`: con el default
(`kernel-adapter` + `user-runtime`) se ejecuta el contrato (50) más el
adaptador (**762 tests**: dispatcher, seccomp, `signal_frame`, `security_uapi`,
`linux_views`, `linux_entry`, `user_runtime` y tests movidos de servicios/fs/
net/gfx) = **880 tests**; con `--no-default-features` quedan los **50 tests**
del contrato standalone. El bloque `conformance` de `abi-linux.toml` está
sincronizado (50/820).

## Mapa orientado a tareas

| Pregunta real | Documento y sección | Código | Test |
|---|---|---|---|
| ¿Qué valor Linux tiene un `errno` y cómo lo convierto? | `tecnica.md` §3.3 | [`../src/errno.rs`](../src/errno.rs), [`../src/convert.rs`](../src/convert.rs) | `errno_values_match_linux`, `linux_errno_roundtrips_through_neutral_errors` |
| ¿Cómo se traduce un `KvError` a `-errno` y viceversa? | `tecnica.md` §3.3 | [`../src/convert.rs`](../src/convert.rs) | `neutral_errors_have_linux_values`, `linux_errno_roundtrips_through_neutral_errors` |
| ¿Cómo se registra la personalidad Linux y qué descriptor expone? | `tecnica.md` §3.4 y §3.12 | [`../src/personality.rs`](../src/personality.rs) | `descriptor_is_coexistent_and_not_native`, `adapter_routes_raw_registers_and_errors` |
| ¿Qué flags son neutrales y cuáles Linux-only? | `tecnica.md` §3.2 y §3.6 | [`../src/flags.rs`](../src/flags.rs) | `neutral_and_linux_flags_agree`, `clone_constants`, `statx_mask_covers_the_linux_basic_stats` |
| ¿Qué tamaño y offsets tiene `struct stat`, `statx` o `clone_args`? | `tecnica.md` §3.9 | [`../src/structs.rs`](../src/structs.rs) | `stat_layout`, `statx_layout_is_256_bytes`, `clone_args_layout_is_the_linux_abi` |
| ¿Qué layout tienen `ucred` y `cmsghdr`? | `tecnica.md` §3.8 | [`../src/socket.rs`](../src/socket.rs) | `credential_control_layouts` |
| ¿Qué constantes de capabilities y layout de `capget`/`capset` hay? | `tecnica.md` §3.5 | [`../src/caps.rs`](../src/caps.rs) | `capability_numbers_match_linux`, `user_header_layout_is_eight_bytes`, `user_data_layout_is_twelve_bytes` |
| ¿Qué seccomp y cuotas modela la capa Linux? | `tecnica.md` §3.8 | [`../src/seccomp/`](../src/seccomp/), [`../src/quota.rs`](../src/quota.rs) | `seccomp_layouts_match_x86_64_linux`, `quota_commands_match_linux`, `dqblk_layout_matches_x86_64_linux` |
| ¿Cómo se instalan los hooks ABI y el frame de señal Linux? | `tecnica.md` §3.13, §3.14 y §3.15 | [`../src/dispatch/mod.rs`](../src/dispatch/mod.rs), [`../src/signal_frame.rs`](../src/signal_frame.rs) | `installed_hooks_route_service_entries_to_the_codec`, `signal_frame_layout_is_22_words_plus_restorer_magic_and_mask` |
| ¿Dónde está la uAPI Linux de red, netlink, cmsg y unix addr? | `estructura.md` §2 (`dispatch/`) | [`../src/dispatch/net/`](../src/dispatch/net/) (`sockopt_uapi.rs`, `cmsg.rs`, `unix_addr.rs`, `netlink_uapi.rs`, `netlink/**`, mapeo rtnetlink en `netlink/route/linux.rs`, `pending_address_writer` en `../src/dispatch/net.rs`) | Tests de `dispatch/net/` (sockopt, cmsg, rights, unix addr, netlink/route, mmsg, icmp, vector) |
| ¿Dónde está la uAPI Linux de DRM e input? | `estructura.md` §2 (`dispatch/`) | [`../src/dispatch/io/drm/`](../src/dispatch/io/drm/) (`master.rs` para master/auth/VT), [`../src/dispatch/io/input/`](../src/dispatch/io/input/) (`uapi.rs`, `hid.rs`, `firmware.rs`; `input_event` 24 B, `EVIOC*`, `EV_*`, `drm_*`, `DRM_IOCTL_*`, codecs) | Tests de `dispatch/io/{drm,input}` |
| ¿Dónde viven el formato de ejecución Linux, RLIMIT, vistas y file caps? | `estado.md` | [`../src/dispatch/process/`](../src/dispatch/process/) (`priority.rs`, `exec/linux_elf.rs`, `rlimit.rs`), [`../src/dispatch/fs/`](../src/dispatch/fs/) (`mount.rs`, `fd_seals.rs`), [`../src/linux_views/`](../src/linux_views/) (`sysfs/uevent.rs`), [`../src/security_uapi/`](../src/security_uapi/) | Tests de `dispatch/process/`, `dispatch/fs/`, `linux_views/`, `security_uapi/` |
| ¿Dónde añado una syscall Linux y actualizo `MAX_NR`? | `estructura.md` §4 "Nueva syscall Linux" | [`../src/syscall.rs`](../src/syscall.rs) | `common_syscall_numbers` |
| ¿Qué identidad ve el userland Linux y qué viene de Kavrion? | `tecnica.md` §3.2 | [`../src/identity.rs`](../src/identity.rs) | `identity_stays_linux_compatible_while_naming_kavrion` |
| ¿Dónde están las constantes de la API nueva de montaje? | `tecnica.md` §3.7 | [`../src/mount.rs`](../src/mount.rs) | `mount_attr_layout_matches_linux`, `mount_attribute_bits_match_neutral_contract` |
| ¿Qué hago si cambio un struct existente? | `estructura.md` §6 | `../src/structs.rs` | Tests de `size_of`/`offset_of` del módulo |
| ¿Por qué `abi-linux` se separa de native y cómo se activa el adaptador? | `estructura.md` §7, `estado.md` | [`../Cargo.toml`](../Cargo.toml), [`repos/kernel/src/abi.rs`](../../kernel/src/abi.rs) | `cargo test -p abi-linux --offline`, `cargo check -p abi-linux --no-default-features --offline` |

## Mapa de módulos y entry points

| Módulo | Archivo | Responsabilidad | API pública | Tests |
|---|---|---|---|---:|
| Raíz | [`../src/lib.rs`](../src/lib.rs) | Declara módulos y reexporta la superficie base. | `ErrnoExt`, `Errno`, `Result`, `LinuxPersonality`, `LinuxSyscallHandler`, `CloneArgs`, escalares, `SyscallResult`. | 0 |
| `caps` | [`../src/caps.rs`](../src/caps.rs) | Capabilities Linux (`capget`/`capset`). | `CAP_LAST_CAP`, `CAP_*`, `LINUX_CAPABILITY_VERSION_1/2/3`, `CapUserHeader`, `CapUserData`. | 3 |
| `convert` | [`../src/convert.rs`](../src/convert.rs) | Traducción auditada de errores. | `From<KvError> for Errno`, `From<Errno> for KvError`, `ErrnoExt`, `result`. | 2 |
| `errno` | [`../src/errno.rs`](../src/errno.rs) | Números de error Linux x86_64. | `Errno` (`repr(i32)`), `Result`, `as_i32`, `as_i64`, `from_i32`. | 2 |
| `flags` | [`../src/flags.rs`](../src/flags.rs) | Flags Linux-only y reexportación de neutrales. | `OpenFlags`/`AccessMode`/`xattr`/`XATTR_*`, `MapFlags`, `ProtFlags`, `CloneFlags`, `StatxMask`, `EpollFlags`, `FutexFlags`. | 5 |
| `identity` | [`../src/identity.rs`](../src/identity.rs) | `SYSNAME=Linux` sobre la identidad Kavrion. | `SYSNAME`, constantes de identidad reexportadas. | 1 |
| `mount` | [`../src/mount.rs`](../src/mount.rs) | API nueva de montaje Linux. | `MOUNT_ATTR_*`, `FSOPEN_CLOEXEC`, `FSMOUNT_CLOEXEC`, `OPEN_TREE_*`, `AT_*`, `MountAttr`, `MOVE_MOUNT_*`, `fsconfig::*`. | 2 |
| `personality` | [`../src/personality.rs`](../src/personality.rs) | Adaptador `AbiPersonality` Linux. | `LinuxSyscallHandler`, `LinuxPersonality`. | 2 |
| `quota` | [`../src/quota.rs`](../src/quota.rs) | ABI de cuotas Linux. | `USRQUOTA`/`GRPQUOTA`/`PRJQUOTA`/`MAXQUOTAS`, `qcmd`, `Q_*`, `QIF_*`, `Dqblk`. | 2 |
| `seccomp` | [`../src/seccomp/`](../src/seccomp/) | ABI de `seccomp(2)` (`abi.rs`, siempre) y motor BPF clásico por slot (`engine.rs`, con `kernel-adapter`). | `AUDIT_ARCH_X86_64`, `SECCOMP_*`, `SockFilter`, `SockFprog`, `SeccompData`, `SeccompResult`, `install_filter`, `evaluate_syscall`, `inherit`, `reset`. | 11 |
| `signal_frame` (feature `kernel-adapter`) | [`../src/signal_frame.rs`](../src/signal_frame.rs) | Codec Linux x86_64 del frame de señal (`rt_sigframe`, `siginfo_t`, `ucontext_t`, `sigreturn`, altstack y validación ring3). | `install_signal_frame_hooks`, `deliver`, `sigreturn`. | 10 |
| `signal` | [`../src/signal.rs`](../src/signal.rs) | Señales y flags de señal. | `Signal`, `SIG*`, `action`, `sig`, `sfd`, `sigev`, `SI_*`. | 2 |
| `socket` | [`../src/socket.rs`](../src/socket.rs) | Control de sockets (`SCM_CREDENTIALS`). | `Ucred` (ej. `PeerCredentials`), `CmsgHdr`. | 1 |
| `statfs` | [`../src/statfs.rs`](../src/statfs.rs) | Magias y flags de `statfs`. | `*_MAGIC`, módulo `st`. | 2 |
| `structs` | [`../src/structs.rs`](../src/structs.rs) | Estructuras `repr(C)` de userspace Linux; reexporta `Timespec` y define localmente todos los layouts movidos desde neutral y los Linux-only. | `Timespec` (reexport); `Timeval`, `Rlimit`, `Itimerspec`, `Itimerval`, `Termios`, `WinSize`, `SignalfdSiginfo`, `UtsName`, `SigEvent`, `SockaddrIn`, `Stat`, `OpenHow`, `XattrArgs`, `IoVec`, `PollFd`, `Fsid`, `Statfs`, `SockaddrNl`, `SockaddrUn`, `StatxTimestamp`, `Statx`, `EpollEvent`, `CloneArgs`, `LinuxDirent`, `LinuxDirent64`, `Ucred`, `CmsgHdr`. | 18 |
| `syscall` | [`../src/syscall.rs`](../src/syscall.rs) | Números de syscall Linux x86_64 y dominios asociados. | `MAX_NR`, `nr`, `inotify`, `ioprio`, `waitid`. | 2 |
| `time` | [`../src/time.rs`](../src/time.rs) | Relojes, timerfd y helpers de tiempo; reexporta `kavrion_abi::time`. | `CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC_U64`, `tfd::*`, `Itimerspec`/`Itimerval`/`Timeval`/`Timespec`. | 1 |
| `types` | [`../src/types.rs`](../src/types.rs) | Escalares neutrales reexportados y constantes Linux de argumentos. | `Pid`..`ClockId`, `seek`, `SyscallResult`, `STD*_FILENO`, `at`, `wait`, `rename`. | 2 |
| `dispatch` (feature `kernel-adapter`) | [`../src/dispatch/`](../src/dispatch/) | Adaptador kernel Linux: handlers de syscalls sobre `kernel-services`, wrappers `Errno`, completions de pending, uAPI Linux extraída y políticas/codecs Linux (red/netlink/rtnetlink, DRM/input/device policy, proceso/exec/prioridad CFS/credenciales/wait status, montajes/F_SEAL/device numbers/tmpfs `mode=1777`, consola, poll/select, SysV IPC, klog, eventfd, namespaces, `BLK*`, `uevent`, `pending_address_writer`) e `install_kernel_hooks()`. | `dispatch()`, `install_kernel_hooks()`, `install_result_encoder()` y los módulos `fs`, `process`, `net`, `io`, `poll`, `select`, `time`, `sysvipc`, `signal`, `xattr`, `futex`, `misc`, `inotify`, `namespace`, `cred`, `user`, etc. | 820 (adaptador) |
| `security_uapi` (feature `kernel-adapter`) | [`../src/security_uapi/`](../src/security_uapi/) | File caps `security.capability`/`VFS_CAP_*`, securebits y transformación de privilegios en exec; hooks `ExecPolicyHook`/`FilePrivilegeReader`/`PrivilegePolicy`. | `install_hooks()`, `file_caps`, `securebits`. | incluidos en adaptador |
| `linux_views` (feature `kernel-adapter`) | [`../src/linux_views/`](../src/linux_views/) | Vistas Linux completas (`proc/`, `sysfs/`, `cgroup2/`, `devfs/`, `devpts/`, `kmsg.rs`, `uapi.rs`) instaladas en los contenedores neutrales de `kernel-fs`. | `install()`, `uninstall()`, `uapi::*`, `proc::*`, `sysfs::SysFs`, `cgroup2::Cgroup2Fs`, `devfs`, `devpts`, `kmsg`. | incluidos en adaptador |
| `user_runtime` (feature `user-runtime`) | [`../src/user_runtime/`](../src/user_runtime/) | Runtime Linux opcional movido de `kernel-user`: wrappers de syscall, E/S y plan de init Linux. | `rt::*`, `io::*`, `init::*`. | incluidos en adaptador |

Total: **880 tests** de host con el default (`kernel-adapter` + `user-runtime`):
60 de contrato standalone (incluidos los 2 de `seccomp::abi`) y 820 de
adaptador (dispatcher, motor seccomp, `signal_frame`, `security_uapi`,
`linux_views`, `linux_entry`, `user_runtime` y tests movidos de servicios/fs/
net/gfx). La tabla no repite el detalle de cada campo; para eso está
`tecnica.md` §3 y el propio código.

## Superficie pública y contratos estables

- `Errno` es `repr(i32)` y sus valores deben coincidir con Linux x86_64. Los
  números existentes no se renumeran. `as_i64()` devuelve el valor negativo que
  viaja en `rax`; `from_i32()` solo reconoce el subconjunto usado hoy y devuelve
  `None` para el resto.
- `convert` es el único puente de errores: `From<KvError> for Errno` es total,
  `From<Errno> for KvError` conserva la ida y vuelta usada y documenta el
  fallback a `KvError::Io` para los `errno` Linux-específicos sin equivalente.
- `LinuxPersonality` implementa `AbiPersonality` con descriptor `id=LINUX`,
  nombre `linux` y `error_value = -errno`; no asigna memoria ni comparte estado
  global.
- Los tipos compartidos que siguen en `kavrion-abi` se reexportan (escalares,
  `Timespec`, `PeerCredentials`/`Ucred`, `OpenFlags`, `AccessMode`, xattr,
  identidad de producto, bits `MOUNT_ATTR_*`, `CLOCK_*`): no se duplican.
  Todos los layouts POSIX/Linux de tiempo, terminal, límites y señales
  (`Timeval`, `Rlimit`, `Itimerval`, `Itimerspec`, `Termios`, `WinSize`,
  `SigEvent`, `SignalfdSiginfo`, `SockaddrIn` y `UtsName`) viven ya en
  `structs.rs` y son layouts propios de esta capa.
- `seccomp::abi` (constantes/structs) está siempre disponible; el motor
  (`seccomp::engine`) y `signal_frame.rs` solo con `kernel-adapter`.
- Los flags propios de esta capa (`MapFlags`, `ProtFlags`, `CloneFlags`,
  `StatxMask`, `EpollFlags`, `FutexFlags`) son newtypes `repr(transparent)` con
  operaciones de bits; cada dominio tiene su tipo.
- Las estructuras de [`structs.rs`](../src/structs.rs) son `repr(C)` (salvo
  `EpollEvent`, `repr(C, packed)`) y sus tamaños/offsets están fijados por
  tests. Los arrays flexibles (`LinuxDirent`, `LinuxDirent64`) solo cubren la
  cabecera; el nombre queda fuera del `size_of`.
- `syscall::nr` contiene los números necesarios para los niveles actuales y
  `MAX_NR=466` es el límite declarado; lo no listado devuelve `-ENOSYS` en el
  despacho Linux del kernel.
- El crate es `no_std` fuera de tests y aplica `forbid(unsafe_code)` fuera de
  tests (los tests del dispatcher usan `unsafe` solo para mapear páginas de
  usuario de prueba). Sin features depende solo de `kavrion-abi`; con
  `kernel-adapter` añade `kernel-core` y `kernel-services`. Un cambio
  incompatible con Linux se hace con un tipo o número nuevo, no reutilizando
  uno existente.

Ejemplo de uso de la capa Linux desde un consumidor:

```rust
use abi_linux::identity::SYSNAME;
use abi_linux::personality::LinuxPersonality;
use abi_linux::{Errno, ErrnoExt, flags::MapFlags};
use kavrion_abi::{AbiDescriptor, AbiId, KvError};

let flags = MapFlags::PRIVATE | MapFlags::ANONYMOUS;
assert!(flags.contains(MapFlags::ANONYMOUS));

assert_eq!(SYSNAME, "Linux");
assert_eq!(Errno::ENOENT.as_i64(), -2);
assert_eq!(KvError::NotFound.as_errno(), Errno::ENOENT);
assert_eq!(LinuxPersonality::descriptor().id, AbiId::LINUX);
assert_eq!(LinuxPersonality::error_value(KvError::BadHandle), -9);
```

El ejemplo verifica el estilo esperado: flags Linux-only, identidad compatible,
traducción explícita de errores y descriptor de personalidad.

## Tests y verificación

| Tipo | Qué cubre | Comando |
|---|---|---|
| Host (880) | Contrato Linux (errno/capabilities/syscalls/señales/flags/layouts/montaje/cuotas/seccomp/statfs), dispatcher kernel (`fs`, `process`, `net`, `io`/DRM/input/console, `poll/epoll`, `select`, `time`, `sysvipc`, `signal`, `xattr`, `futex`, `misc`, `inotify`, `namespace`, `cred`, hooks de mount/device policy), motor seccomp (9 tests), codec `signal_frame` (10 tests), `security_uapi`, `linux_views` y `user_runtime`. | `cargo test -p abi-linux --offline -- --test-threads=1` |
| Contrato standalone (50) | El contrato Linux sin `kernel-adapter` ni servicios. | `cargo test -p abi-linux --no-default-features --offline` |
| Compilación bare-metal | Que el crate compila para el target del kernel sin `std`. | `cargo check -p abi-linux --target x86_64-unknown-none --offline` |
| Lint | Ausencia de avisos en el crate y sus tests. | `cargo clippy -p abi-linux --all-targets --offline -- -D warnings` |
| Integración externa | Registro y despacho de la personalidad Linux a través de `kernel` y el userland Arch-compat. | Tests de `kernel`, smokes de `repos/tests` y E2E libvirt |

No hay un binario bare-metal propio en este crate: los smokes ejercitan la ABI
Linux a través de `kernel` y del userland del perfil compat.

Validación local vigente (2026-12-30): workspace con **3251 tests** passed /
0 failed / 7 ignored; `fmt --check`, clippy workspace all-targets, bare-metal
default y `abi-linux`, clippy UEFI `--features uefi,abi-linux`, builds
native-only y UEFI release, `cargo tree` default sin `abi-linux`, tests de
packaging y gate de `repos/tests/userland/build.sh` (default rc=2; explícito
`KAVRION_ABI=linux` OK) en verde. No se ejecutaron QEMU/libvirt/E2E, builds de
ISO, `xtask image`, `mkxiso`, `xpm`/`xpkg`/`xpm-aur` en esta pasada.

## Límites, deuda y próximos pasos

- Fase 1 completada: el contrato Linux está separado de `kavrion-abi`, con
  `convert`, `personality` y reexportación de los tipos neutrales que siguen en
  `kavrion-abi`. Fase 2/3: el dispatcher Linux vive en `src/dispatch/` (136
  archivos, con toda la uAPI Linux extraída de red/netlink, DRM/input,
  proceso/exec/rlimit, montajes, consola/termios, poll/select, SysV IPC, klog y
  time) como adaptador sobre `kernel-services`, activado por la feature
  `kernel-adapter` (default del crate), desactivable con
  `default-features = false` para userland. La pasada de
  extracción/neutralización de 2026-12-29 trasladó a `dispatch/` la tabla CFS y
  el mapeo de `nice` (`process/priority.rs`), el parseo ELF64
  (`process/exec/linux_elf.rs`), `F_SEAL_*` (`fs/fd_seals.rs`), los hooks de
  layout raíz/montajes virtuales/cgroup/autorización/fscontext y la inyección
  de `mode=1777` en tmpfs (`fs/mount.rs`), master/auth/VT DRM
  (`io/drm/master.rs`), la política de nodos/firmware
  (`io::install_device_policy()`), la uAPI input (`io/input/uapi.rs`), el mapeo
  rtnetlink (`net/netlink/route/linux.rs`), el `pending_address_writer`
  (`net.rs`), el parser `uevent` (`linux_views/sysfs/uevent.rs`), las reglas de
  credenciales (`cred.rs`), las máscaras de wait status (`process.rs`), los
  `EFD_*`/`EventfdFlags` (`misc.rs`), `nstype` (`namespace.rs`), los ioctls
  `BLK*` (`io.rs`), la política W+X de exec y el umask `0o022`
  (`process/exec/mod.rs`) y los device numbers neutrales (`fs/meta.rs`,
  `fs/mutate.rs`, `linux_views/devpts`). Además viven aquí
  `src/seccomp/{mod,abi,engine,tests}.rs`, `src/signal_frame.rs`,
  `src/security_uapi/`, `src/linux_views/` (`proc`, `sysfs`, `cgroup2`, `devfs`,
  `devpts`, `kmsg`, `uapi`) y `src/user_runtime/` (feature `user-runtime`).
  `dispatch::install_kernel_hooks()` registra result encoder, hooks de red,
  `io::install_device_policy()`, hooks de política seccomp (`reset`/`inherit`),
  exec-formato (que instala montajes, prioridad CFS y umask), `security_uapi`,
  `waitid`/`wait4`, signal-wait, signalfd, inotify, poll/select, SysV IPC y
  signal-frame; `linux_views::install()` instala las vistas. La composición del
  kernel (`repos/kernel/src/abi.rs`) registra `NativePersonality` siempre y
  `LinuxPersonality` solo con la feature `abi-linux`; el build por defecto es
  native-only y el perfil Arch-compat activa la feature explícitamente y fija
  PID 1 a `AbiId::LINUX`.
- La capa es opcional en la composición; `abi-native` no depende de ella y el
  default de `kernel` no la enlaza (`cargo tree -p kernel` no muestra
  `abi-linux`). El paquete base ya existe: manifiesto `abi-linux.toml` (schema
  1, id `linux`, `default = false`, `kernel-adapter`, runtimes arch/systemd/
  hyprland/xpm, `contract_tests=60`, `adapter_tests=820`, `signed=false`) y
  `PKGBUILD` de `kavrion-abi-linux` (provides `abi-linux`, depends
  `kavrion-kernel`, instala `/usr/lib/kavrion/abis/abi-linux/manifest.toml`). El
  perfil Arch-compat sigue necesitando la capa para systemd/Hyprland/xpm.
- Los tests del dispatcher activan la feature `test-support` de `kernel-services`
  (dev-dependency) para acceder a sus helpers de prueba sin afectar al build
  normal; `lib.rs` hace `pub use kernel_services` con `kernel-adapter`.
- Neutralidad y propiedad tras el corte de 2026-12-29: `kernel-core` usa
  `WriteExecutePolicy::Strict` por defecto y `AllowUser` solo lo instala
  `src/linux_entry.rs`; `kernel-net` conserva el modelo neutral
  (`network`/`netlink::route`) sin tablas wire; `kernel-fs` usa fallbacks
  neutrales vacíos (`sysfs/fallback.rs` y `devfs/catalog.rs`) con hooks para las
  vistas Linux; `kernel-services` expone hooks/APIs neutrales y no contiene la
  uAPI/tablas Linux. No hay wrapper `dynamic::plan_main(&Elf64Header)` en
  producción: queda `plan_main_image` neutral y el parseo ELF64 Linux en
  `dispatch/process/exec/linux_elf.rs`.
- Codecs de wire de protocolo que no son deuda de ABI de userspace:
  - netlink: la uAPI y los mapeos numéricos/wire de rtnetlink (`linux_errno`,
    `AF_*`, `ARPHRD_*`, `IF_OPER_*`, `RT_SCOPE_*`, `RTPROT_*`, `RTN_*`,
    `RT_TABLE_*`) viven en `repos/abi-linux/src/dispatch/net/netlink_uapi.rs`,
    `repos/abi-linux/src/dispatch/net/netlink/route/linux.rs`,
    `repos/abi-linux/src/dispatch/net/netlink/route/wire.rs` y
    `repos/abi-linux/src/dispatch/net/netlink/route/route_wire.rs`; el modelo
    neutral y su API pública quedan en `repos/net/src/network` y
    `repos/net/src/netlink/route.rs`, y `repos/services/src/net/route.rs`
    convierte semánticamente. `kernel-net` no contiene tablas numéricas ni wire
    rtnetlink.
  - `kernel-fs`: `wire_error`/`map_wire_error` en `repos/fs/src/ninep/wire.rs`
    traducen `Rlerror` de 9P2000.L (protocolo 9P).
- Deuda restante honesta: `abi-linux.toml` `signed=false` (sin clave del
  propietario en el workspace); faltan `Rusage`, `SigAction` y `SigSet` en
  `structs.rs`. En servicios queda un modelo neutral/POSIX acotado:
  sesión/tty/fork (`services/src/process/session.rs:85-170`,
  `services/src/process/tty.rs:32-118`, `services/src/process/fork.rs:57,280`
  y `services/src/process/limits.rs`), DAC chmod/chown
  (`services/src/vfs/permissions.rs:197-245`), nombres de opciones tmpfs
  (`services/src/fd/mount.rs:291-333`), rutas de nodo y formato sysfs DRM
  (`services/src/drm/mod.rs:47-49,170-178` y
  `services/src/drm/sysfs_hooks.rs`), `ping_group_range` (movido a `dispatch/net/ping_group_range.rs`)
  (`services/src/net/icmp_socket.rs:10-75`), comentarios `CLONE_NEWUTS`
  (`services/src/process/uts.rs`) y catálogo devfs de test-support
  (`services/src/vfs/state/test_support.rs`). En `kernel-fs`,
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
  firmado y el hardware físico siguen pendientes.
- Faltan `Rusage`, `SigAction` y `SigSet` (`OPENAT2`, `OpenHow`, `Itimerval` y
  los flags `RESOLVE_*` de `openat2` ya están en `dispatch/fs_extra`); `from_i32()`
  no es exhaustivo; la conformidad automática contra headers de Linux sigue
  pendiente.
- `From<Errno> for KvError` no es biyectivo: las variantes Linux-específicas no
  usadas caen a `KvError::Io` y `Corrupted` comparte `EIO` con `Io`.
- Cualquier struct nuevo que cruce la syscall necesita test de tamaño,
  alineación y offsets; no se acepta un layout “razonable” sin comprobación.

## Documentos relacionados y reglas de dependencia

Dentro del workspace, por nombre:

- [`../../abi/docs/README.md`](../../abi/docs/README.md):
  contrato neutral `kavrion-abi` y KNA-1.
- [`../../abi-native/docs/README.md`](../../abi-native/docs/README.md):
  personalidad nativa por defecto, sin dependencia de `abi-linux`.
- [`repos/kernel/src/abi.rs`](../../kernel/src/abi.rs): registro y enrutado de
  personalidades en la composición del kernel.
- [`../src/dispatch/net/netlink/wire.rs`](../src/dispatch/net/netlink/wire.rs),
  [`../src/dispatch/net/netlink/route/linux.rs`](../src/dispatch/net/netlink/route/linux.rs),
  [`../src/dispatch/net/netlink_uapi.rs`](../src/dispatch/net/netlink_uapi.rs)
  y [`../../fs/src/ninep/wire.rs`](../../fs/src/ninep/wire.rs): codecs y
  tablas locales de `errno` de wire (netlink/rtnetlink y 9P2000.L).
- [`docs/estado-y-roadmap.md`](../../../docs/estado-y-roadmap.md),
  [`docs/estructura.md`](../../../docs/estructura.md) y
  [`docs/build-y-pruebas.md`](../../../docs/build-y-pruebas.md): estado,
  organización y validación del workspace.

Reglas de dependencia:

```text
abi-linux (contrato) -> kavrion-abi -> (nada)
abi-linux (feature kernel-adapter) -> kernel-core, kernel-services
abi-native -> kavrion-abi                      # no depende de abi-linux
kernel -> abi-linux                            # opcional: feature `abi-linux`
kernel-user -> kavrion-abi (userland nativo KNA-1; runtime Linux en abi_linux::user_runtime)
```

No debe haber dependencias circulares ni crates externos dentro de
`abi-linux`. `kernel-services` solo se enlaza con la feature `kernel-adapter`;
`default-features = false` deja el contrato standalone para consumidores de
biblioteca/kernel. La
dependencia `abi-linux` de `kernel` es `optional = true`; `default` de `kernel`
contiene `abi-native` y no `abi-linux`, y la feature `abi-linux` activa
`dep:abi-linux` (verificado por `repos/core/tests/architecture.rs`).

## Cómo mantener este índice

1. Si añades, renombras o eliminas un documento en `docs/`, actualiza el
   inventario y el mapa de tareas en el mismo cambio. El README del repo es el
   índice y debe enlazar la página nueva.
2. Si añades un módulo, un tipo público o un test relevante, actualiza la tabla
   de módulos (`contrato.md` y este documento) y el total de tests (`estado.md`).
3. Si cambias un contrato estable, actualiza `tecnica.md` §3-§5, el test de
   layout y la sección de límites.
4. Si cambia el estado de fases o la composición del kernel, actualiza
   `estado.md` y “Límites, deuda y próximos pasos” sin prometer funcionalidad
   que el código no tenga.
5. Verifica que todos los enlaces relativos (`../src/...`, `../README.md`,
   `contrato.md`, `estado.md`, `uso.md`, `licencia.md`, `tecnica.md`,
   `estructura.md`, `../../abi/docs/README.md`, etc.) resuelven. No uses
   rutas absolutas locales ni enlaces a documentos internos que no estén
   publicados en el repo.
