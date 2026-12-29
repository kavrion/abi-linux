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
    ├── mount.rs
    ├── personality.rs
    ├── quota.rs
    ├── seccomp/          # mod.rs, abi.rs (contrato), engine.rs y tests.rs (kernel-adapter)
    ├── signal.rs
    ├── signal_frame.rs   # codec Linux del frame de señal (feature kernel-adapter)
    ├── socket.rs
    ├── statfs.rs
    ├── structs.rs
    ├── syscall.rs
    ├── time.rs
    ├── types.rs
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
| `lib.rs` | 50 | Declara módulos, aplica `no_std`/`forbid(unsafe_code)` fuera de tests, gatea `dispatch`, `signal_frame` y el motor seccomp con `kernel-adapter`, reexporta `kernel_services` con la feature y reexporta la superficie base. | `ErrnoExt`, `Errno`, `Result`, `LinuxPersonality`, `LinuxSyscallHandler`, `CloneArgs`, `Gid`, `Ino`, `Mode`, `Off`, `Pid`, `Size`, `SyscallResult`, `Uid`, `kernel_services`. |
| `dispatch/` | 687 en `mod.rs`; 62 archivos | Adaptador kernel Linux movido del antiguo `kernel/src/syscall/`: handlers sobre `kernel-services`, wrappers `Errno` (`dispatch/user.rs`), completions de sleep/pending, codecs Linux (`waitid`/`wait4`, signalfd, inotify, timerfd, señales) e instalación de hooks. | `dispatch()`, `install_result_encoder()`, `install_kernel_hooks()` y módulos `fs`, `process`, `net`, `poll`, `select`, `time`, `sysvipc`, `signal`, `xattr`, `futex`, `inotify`, `misc`, `io`, `user`, etc. |
| `caps.rs` | 180 | Capabilities Linux x86_64, versiones de `capget`/`capset` y layouts de usuario. | `CAP_LAST_CAP`, `CAP_*`, `LINUX_CAPABILITY_VERSION_1/2/3`, `capability_data_entries`, `CapUserHeader`, `CapUserData`. |
| `convert.rs` | 317 | Puente auditado entre `KvError` y `Errno`. | `From<KvError> for Errno`, `From<Errno> for KvError`, `ErrnoExt`, `result`. |
| `errno.rs` | 223 | Números de error Linux x86_64 y conversiones enteras. | `Errno` (`repr(i32)`), `Result`, `as_i32`, `as_i64`, `from_i32`. |
| `flags.rs` | 248 | Flags Linux-only y reexportación de los neutrales. | `OpenFlags`/`AccessMode`/`xattr`/`XATTR_*` (reexport), `MapFlags`, `ProtFlags`, `CloneFlags`, `StatxMask`, `EpollFlags`, `FutexFlags`. |
| `identity.rs` | 30 | Identidad Linux: reexporta la de producto y fija `SYSNAME`. | `SYSNAME`, `PRODUCT`, `PRODUCT_VERSION`, `RELEASE`, `VERSION`, `MACHINE`, `VERSION_LINE`, `OS_RELEASE`, `VERSION_SYSCTL`. |
| `mount.rs` | 102 | API nueva de montaje Linux y alias `MOUNT_ATTR_*`. | `MOUNT_ATTR_*`, `FSOPEN_CLOEXEC`, `FSMOUNT_CLOEXEC`, `OPEN_TREE_*`, `AT_*`, `MountAttr`, `MOVE_MOUNT_*`, `fsconfig::*`. |
| `personality.rs` | 93 | Adaptador `AbiPersonality` para la personalidad Linux. | `LinuxSyscallHandler`, `LinuxPersonality` (`new`, `descriptor`, `error_value`, `dispatch`). |
| `quota.rs` | 113 | ABI de cuotas Linux (`quotactl_fd`, `dqblk`). | `USRQUOTA`/`GRPQUOTA`/`PRJQUOTA`/`MAXQUOTAS`, `qcmd`, `Q_*`, `QIF_*`, `Dqblk` (72 bytes). |
| `seccomp/` | 4 archivos, 1041 en total | ABI de `seccomp(2)` en `abi.rs` (siempre) y motor BPF clásico por slot en `engine.rs` (con `kernel-adapter`); `tests.rs` cubre 9 tests de motor. `mod.rs` reexporta contrato y, bajo `kernel-adapter`, la API del motor. | `AUDIT_ARCH_X86_64`, `BPF_MAXINSNS`, `SECCOMP_*`, `SockFilter`, `SockFprog`, `SeccompData`, `SeccompResult`, `decode_action`, `evaluate_syscall`, `install_filter`, `install_strict_filter`, `verify_filter`, `inherit`, `reset`, `reset_all`. |
| `signal.rs` | 110 | Señales y flags de `sigaction`/`sigprocmask`/`signalfd`/`sigevent`; en `dispatch/signal.rs` se traduce con `service_signal`/`linux_signal` y `translate_sa_flags*`. | `Signal`, `SIG*`, módulos `action`, `sig`, `sfd`, `sigev`, `SI_*`. |
| `signal_frame.rs` | 677 | Codec Linux x86_64 del frame de señal (feature `kernel-adapter`): `rt_sigframe`, `siginfo_t`, `ucontext_t`, `handler_frame`, `sigreturn`, validación canónica ring3 y altstack. | `install_signal_frame_hooks()`, `deliver`, `sigreturn` (internos del codec). |
| `socket.rs` | 40 | Credenciales y cabecera de mensajes de control de sockets. | `Ucred` (alias de `PeerCredentials`), `CmsgHdr`. |
| `statfs.rs` | 91 | Magias de filesystem y bits de `f_flags`. | `*_MAGIC`, módulo `st`. |
| `structs.rs` | 582 | Estructuras `repr(C)` que cruzan la syscall Linux x86_64; reexporta los tipos neutrales que siguen en `kavrion-abi` y aloja los movidos desde neutral. | `Timespec`, `Timeval`, `Rlimit`, `Termios`, `WinSize`, `Itimerspec`, `Itimerval` (reexport); `SignalfdSiginfo`, `UtsName`, `SigEvent`, `SockaddrIn` (locales, movidos desde neutral); `Stat`, `OpenHow`, `XattrArgs`, `IoVec`, `PollFd`, `Fsid`, `Statfs`, `SockaddrNl`, `SockaddrUn`, `StatxTimestamp`, `Statx`, `EpollEvent`, `CloneArgs`, `LinuxDirent`, `LinuxDirent64`, `Ucred`, `CmsgHdr`. |
| `syscall.rs` | 473 | Números de syscall Linux x86_64 y constantes de dominios asociados. | `MAX_NR=466`, `nr::*`, `inotify::*`, `ioprio::*`, `waitid::*`. |
| `time.rs` | 33 | Relojes, flags de timerfd y reexport de `kavrion_abi::time`. | `CLOCK_*`, `USEC_PER_SEC`, `NSEC_PER_SEC_U64`, `tfd::*`, `Timespec`, `Timeval`, `Itimerspec`, `Itimerval`. |
| `types.rs` | 61 | Reexporta escalares neutrales y añade constantes de argumentos Linux. | `Pid`..`ClockId` y `seek` (reexport), `SyscallResult`, `STD*_FILENO`, módulos `at`, `wait`, `rename`. |

Total de `src/` de contrato y codecs (sin `dispatch/` ni `seccomp/`): unas
3420 líneas (incluye `signal_frame.rs`); `seccomp/` suma 1041 líneas;
`src/dispatch/` suma 62 archivos (unos 32000 líneas) del antiguo dispatcher
Linux.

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
  (como result encoder, política seccomp, `waitid`/`wait4`, signal-wait,
  signalfd, inotify y signal-frame). Los layouts Linux de esos formatos se
  implementan aquí (`dispatch/*`, `signal_frame.rs`), nunca en services.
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
| `seccomp` | 11 | 2 tests de contrato (`seccomp::abi`: constantes `SECCOMP_*` y layouts de `SockFilter`/`SockFprog`/`SeccompData`) + 9 del motor (`seccomp::tests`: verifier, intérprete, acciones, herencia fork/exec, TSYNC, no_new_privs, veredictos letales/trap). Los 2 de contrato están incluidos en los 49 standalone. |
| `signal` | 2 | Señales comunes y flags de `signalfd`. |
| `signal_frame` (feature `kernel-adapter`) | 10 | Layout de 22 palabras + restorer/magic/mask, `siginfo_t`/`ucontext_t`, `handler_frame`, `sigreturn`, validación canónica ring3, altstack, hooks y pila alta. |
| `socket` | 1 | Layout de `Ucred` (12 bytes) y `CmsgHdr` (16 bytes). |
| `statfs` | 2 | Magias de filesystem y bits de flags distintos. |
| `structs` | 18 | Tamaños, alineaciones y offsets de todos los structs, incluidos `OpenHow`, `XattrArgs`, `Itimerspec`/`Itimerval`, `SigEvent`, `SignalfdSiginfo`, `Sockaddr*`, `UtsName`, `Statfs`, `Statx`, `EpollEvent`, `dirent` y `CloneArgs` VER0/VER1/VER2. |
| `syscall` | 2 | Números de syscall comunes y encoding `ioprio`. |
| `time` | 1 | `Timespec::from_nanos` y `as_nanos` sobre el tipo neutral reexportado. |
| `types` | 2 | Transparencia de newtypes reexportados y constantes `AT_*`. |
| `lib` | 0 | Solo reexporta. |
| `dispatch` | 336 | Syscalls del adaptador kernel Linux: fs, process, net, poll/epoll, select, time, sysvipc, signal, inotify, xattr, futex, misc, io, etc., más `install_kernel_hooks`. |
| **Total (con `kernel-adapter`)** | **404** | 49 de contrato + 336 del dispatcher + 9 del motor seccomp + 10 de `signal_frame`. |
| **Total standalone (`--no-default-features`)** | **49** | Solo contrato Linux (incluye los 2 tests de `seccomp::abi`). |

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
- Tablas de `errno` de protocolos de wire (rtnetlink en `kernel-net`, 9P en
  `kernel-fs`): son codecs de protocolo locales de esos crates, no frames ABI de
  userspace.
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
kernel-user -> abi-linux (default-features = false)
```

- `kavrion-abi` no depende de `abi-linux`; `abi-native` tampoco.
- La feature `kernel-adapter` (default del crate) activa `kernel-core` y
  `kernel-services` y compila `dispatch/`. Desactivarla
  (`default-features = false`) deja solo el contrato Linux para userland
  (`kernel-user`).
- `repos/kernel/src/abi.rs` registra `NativePersonality` siempre y
  `LinuxPersonality` solo con la feature `abi-linux`. La dependencia
  `abi-linux` de `kernel` es `optional = true`; el default (`abi-native`) es
  native-only y no la enlaza. El perfil Arch-compat activa la feature
  `abi-linux`; `kernel-user` usa `default-features = false` (solo contrato).
  El repo incluye el manifiesto `abi-linux.toml` (schema 1, `default=false`) y
  el `PKGBUILD` de `kavrion-abi-linux` (instala
  `/usr/lib/kavrion/abis/abi-linux/manifest.toml`).
- Sin dependencias circulares; el grafo de `Cargo.toml` manda.
- Límite blando de archivo: 600 líneas; duro: 800. `signal_frame.rs` (677)
  supera el límite blando y `structs.rs` (582), `seccomp/engine.rs` (473) y
  `seccomp/tests.rs` (417) quedan por debajo; `dispatch/net.rs`,
  `dispatch/tests.rs` y `dispatch/process.rs` superan el límite de archivo del
  antiguo dispatcher y son deuda de división por dominio. El contrato
  (`syscall.rs`, `convert.rs`, `flags.rs`, `errno.rs`) queda dentro del límite
  blando.
