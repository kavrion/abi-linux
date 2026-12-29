# abi-linux — documentación

`docs/` es el portal de navegación de `abi-linux`, el crate opcional de la
personalidad Linux x86_64 de Kavrion. Contiene el contrato de userspace Linux
que antes vivía en el antiguo `kernel-abi` (errno, syscalls, flags, estructuras
`repr(C)`, capabilities, señales, sockets, montaje, cuotas, `seccomp`,
`statfs`, tiempos e identidad con `SYSNAME="Linux"`), el motor seccomp
(`src/seccomp/{mod,abi,engine,tests}.rs`) y el codec Linux del frame de señal
(`src/signal_frame.rs`: `rt_sigframe`, `siginfo_t`, `ucontext_t`,
`sigreturn`), además del adaptador de kernel Linux `dispatch/` (62 archivos,
movido desde el antiguo `kernel/src/syscall/`), que traduce los syscalls a los
servicios neutrales de `kernel-services`, instala sus hooks y devuelve
`-errno`. `src/structs.rs` aloja `SignalfdSiginfo`, `UtsName`, `SigEvent` y
`SockaddrIn` (movidos desde `kavrion-abi`) y reexporta los tipos neutrales que
quedan en `kavrion_abi::types`.

El contrato Linux se traduce a `kavrion-abi` mediante `convert` y `personality`
(`AbiPersonality` con `AbiId::LINUX`). La feature `kernel-adapter` (default)
activa `kernel-core`/`kernel-services` (con `pub use kernel_services`) y
compila `dispatch/`, `signal_frame.rs` y el motor seccomp; para userland se usa
`default-features = false` y queda solo el contrato sobre `kavrion-abi`
(`seccomp::abi` incluido). `abi-native` no depende de `abi-linux`.
`repos/kernel` declara `abi-linux` como dependencia opcional y solo la activa
con la feature `abi-linux` (perfil Arch-compat); el build por defecto es
native-only. `kernel-user` usa `default-features = false` (solo contrato, sin
`kernel-services`). El repo incluye además el manifiesto `abi-linux.toml`
(schema 1, `default = false`) y el `PKGBUILD` de `kavrion-abi-linux`. Esta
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
| Revisar coexistencia multi-ABI y compatibilidad | `tecnica.md` §3.12 y §5 | `../src/personality.rs`, `../../kernel/src/abi.rs` |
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

No hay carpeta `tests/`, `benches/` ni `examples/` en este repo. Los 404 tests
de host con `kernel-adapter` (49 de contrato + 336 de dispatcher + 9 del motor
seccomp + 10 de `signal_frame`) viven en `#[cfg(test)] mod tests` dentro de
`src/`; con `--no-default-features` se ejecutan los 49 tests del contrato
standalone (los 2 de `seccomp::abi` están incluidos en esos 49).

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
| ¿Cómo se instalan los hooks ABI y el frame de señal Linux? | `tecnica.md` §3.13 y §3.14 | [`../src/dispatch/mod.rs`](../src/dispatch/mod.rs), [`../src/signal_frame.rs`](../src/signal_frame.rs) | `installed_hooks_route_service_entries_to_the_codec`, `signal_frame_layout_is_22_words_plus_restorer_magic_and_mask` |
| ¿Dónde añado una syscall Linux y actualizo `MAX_NR`? | `estructura.md` §4 "Nueva syscall Linux" | [`../src/syscall.rs`](../src/syscall.rs) | `common_syscall_numbers` |
| ¿Qué identidad ve el userland Linux y qué viene de Kavrion? | `tecnica.md` §3.2 | [`../src/identity.rs`](../src/identity.rs) | `identity_stays_linux_compatible_while_naming_kavrion` |
| ¿Dónde están las constantes de la API nueva de montaje? | `tecnica.md` §3.7 | [`../src/mount.rs`](../src/mount.rs) | `mount_attr_layout_matches_linux`, `mount_attribute_bits_match_neutral_contract` |
| ¿Qué hago si cambio un struct existente? | `estructura.md` §6 | `../src/structs.rs` | Tests de `size_of`/`offset_of` del módulo |
| ¿Por qué `abi-linux` se separa de native y cómo se activa el adaptador? | `estructura.md` §7, `estado.md` | [`../Cargo.toml`](../Cargo.toml), [`../../kernel/src/abi.rs`](../../kernel/src/abi.rs) | `cargo test -p abi-linux --offline`, `cargo check -p abi-linux --no-default-features --offline` |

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
| `structs` | [`../src/structs.rs`](../src/structs.rs) | Estructuras `repr(C)` de userspace Linux; reexporta los tipos neutrales que siguen en `kavrion-abi` y define localmente los movidos desde neutral. | `Timespec`, `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerspec`, `Itimerval` (reexportados); `SignalfdSiginfo`, `UtsName`, `SigEvent`, `SockaddrIn`, `Stat`, `OpenHow`, `XattrArgs`, `IoVec`, `PollFd`, `Fsid`, `Statfs`, `SockaddrNl`, `SockaddrUn`, `StatxTimestamp`, `Statx`, `EpollEvent`, `CloneArgs`, `LinuxDirent`, `LinuxDirent64`, `Ucred`, `CmsgHdr`. | 18 |
| `syscall` | [`../src/syscall.rs`](../src/syscall.rs) | Números de syscall Linux x86_64 y dominios asociados. | `MAX_NR`, `nr`, `inotify`, `ioprio`, `waitid`. | 2 |
| `time` | [`../src/time.rs`](../src/time.rs) | Relojes, timerfd y helpers de tiempo; reexporta `kavrion_abi::time`. | `CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC_U64`, `tfd::*`, `Itimerspec`/`Itimerval`/`Timeval`/`Timespec`. | 1 |
| `types` | [`../src/types.rs`](../src/types.rs) | Escalares neutrales reexportados y constantes Linux de argumentos. | `Pid`..`ClockId`, `seek`, `SyscallResult`, `STD*_FILENO`, `at`, `wait`, `rename`. | 2 |
| `dispatch` (feature `kernel-adapter`) | [`../src/dispatch/`](../src/dispatch/) | Adaptador kernel Linux: handlers de syscalls sobre `kernel-services`, wrappers `Errno`, completions de pending y `install_kernel_hooks()`. | `dispatch()`, `install_kernel_hooks()`, `install_result_encoder()` y los módulos `fs`, `process`, `net`, `poll`, `select`, `time`, `sysvipc`, `signal`, `xattr`, `futex`, `misc`, `inotify`, `user`, etc. | 336 |

Total: 404 tests de host con `kernel-adapter` (49 de contrato + 336 del
dispatcher + 9 del motor seccomp + 10 de `signal_frame`; los 2 tests de
`seccomp::abi` ya están dentro de los 49 de contrato). La tabla no repite el
detalle de cada campo; para eso está `tecnica.md` §3 y el propio código.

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
  `Timespec`, `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerval`,
  `Itimerspec`, `PeerCredentials`/`Ucred`, `OpenFlags`, `AccessMode`, xattr,
  identidad de producto, bits `MOUNT_ATTR_*`, `CLOCK_*`): no se duplican.
  `SigEvent`, `SignalfdSiginfo`, `SockaddrIn` y `UtsName` se movieron desde
  `kavrion-abi` a `structs.rs` y son ya layouts propios de esta capa.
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
| Host (404) | Contrato Linux (errno/capabilities/syscalls/señales/flags/layouts/montaje/cuotas/seccomp/statfs), dispatcher kernel (`fs`, `process`, `net`, `poll/epoll`, `select`, `time`, `sysvipc`, `signal`, `xattr`, `futex`, `misc`, `inotify`), motor seccomp (9 tests) y codec `signal_frame` (10 tests). | `cargo test -p abi-linux --offline -- --test-threads=1` |
| Contrato standalone (49) | El contrato Linux sin `kernel-adapter` ni servicios. | `cargo test -p abi-linux --no-default-features --offline` |
| Compilación bare-metal | Que el crate compila para el target del kernel sin `std`. | `cargo check -p abi-linux --target x86_64-unknown-none --offline` |
| Lint | Ausencia de avisos en el crate y sus tests. | `cargo clippy -p abi-linux --all-targets --offline -- -D warnings` |
| Integración externa | Registro y despacho de la personalidad Linux a través de `kernel` y el userland Arch-compat. | Tests de `kernel`, smokes de `repos/tests` y E2E libvirt |

No hay un binario bare-metal propio en este crate: los smokes ejercitan la ABI
Linux a través de `kernel` y del userland del perfil compat.

## Límites, deuda y próximos pasos

- Fase 1 completada: el contrato Linux está separado de `kavrion-abi`, con
  `convert`, `personality` y reexportación de los tipos neutrales que siguen en
  `kavrion-abi`. Fase 2/3: el dispatcher Linux vive en `src/dispatch/` (62
  archivos movidos desde `repos/kernel/src/syscall/`) como adaptador fino sobre
  `kernel-services`, activado por la feature `kernel-adapter` (default del
  crate), desactivable con `default-features = false` para userland. Además se
  movieron aquí `src/seccomp/{mod,abi,engine,tests}.rs` (motor seccomp y estado
  por slot) y `src/signal_frame.rs` (codec Linux de entrega/retorno de señal);
  `dispatch::install_kernel_hooks()` registra result encoder, hooks de política
  seccomp, `waitid`/`wait4`, signal-wait, signalfd, inotify y signal-frame en
  `kernel-services`. La composición del kernel (`repos/kernel/src/abi.rs`)
  registra `NativePersonality` siempre y `LinuxPersonality` solo con la feature
  `abi-linux`; el build por defecto es native-only y el perfil Arch-compat
  activa la feature explícitamente y fija PID 1 a `AbiId::LINUX`.
- La capa es opcional en la composición; `abi-native` no depende de ella y el
  default de `kernel` no la enlaza (`cargo tree -p kernel` no muestra
  `abi-linux`). `kernel-user` declara `abi-linux` con
  `default-features = false` (solo contrato; sin `kernel-services`). El
  paquete base ya existe: manifiesto `abi-linux.toml` (schema 1, id `linux`,
  `default = false`, `kernel-adapter`, runtimes arch/systemd/hyprland/xpm y
  bloque `conformance` pendiente de sincronizar con los 404 tests) y `PKGBUILD`
  de `kavrion-abi-linux` (provides `abi-linux`, depends `kavrion-kernel`,
  instala `/usr/lib/kavrion/abis/abi-linux/manifest.toml`). El perfil
  Arch-compat sigue necesitando la capa para systemd/Hyprland/xpm.
- Los tests del dispatcher activan la feature `test-support` de `kernel-services`
  (dev-dependency) para acceder a sus helpers de prueba sin afectar al build
  normal; `lib.rs` hace `pub use kernel_services` con `kernel-adapter`.
- Tablas wire de protocolo que siguen siendo codecs locales de sus crates, no
  capas de personalidad ni deuda de ABI de userspace:
  - `kernel-net`: `linux_errno` en `netlink/route/wire.rs` traduce errores para
    rtnetlink (protocolo netlink).
  - `kernel-fs`: `wire_error`/`map_wire_error` en `ninep/proto.rs` traducen
    `Rlerror` de 9P2000.L (protocolo 9P).
- Deuda restante honesta del refactor (superficies de servicio/protocolo):
  `/proc`, `/sys`, cgroup2 y sus backends en `kernel-fs`/servicios; netlink y
  `net/netlink_socket`; DRM/input/console termios e ioctls UAPI; structs
  POSIX/Linux compartidos (`Termios`, `WinSize`, `Timeval`, `Itimerval`,
  `Itimerspec`, `Rlimit`) en `kavrion-abi`; y loader ELF/auxv/platform Linux en
  servicios. El servidor KNA-1 nativo completo (VM/IPC/FS por handles), el
  userland ring3 nativo, ARM/aarch64 y microkernel siguen siendo el siguiente
  gran bloque.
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
- [`../../kernel/src/abi.rs`](../../kernel/src/abi.rs): registro y enrutado de
  personalidades en la composición del kernel.
- [`../../net/src/netlink/route/wire.rs`](../../net/src/netlink/route/wire.rs)
  y [`../../fs/src/ninep/proto.rs`](../../fs/src/ninep/proto.rs):
  tablas locales de `errno` de wire documentadas como deuda.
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
kernel-user -> abi-linux (default-features = false)
```

No debe haber dependencias circulares ni crates externos dentro de
`abi-linux`. `kernel-services` solo se enlaza con la feature `kernel-adapter`;
`default-features = false` deja el contrato standalone para userland. La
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
