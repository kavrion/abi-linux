# abi-linux

`repos/abi-linux` aloja el crate opcional `abi-linux` (import `abi_linux`): la
personalidad **Linux x86_64** y la capa de traducción de Kavrion.

El crate separa dos piezas:

- **Contrato Linux**: `errno`, números de syscall, flags Linux-only,
  estructuras `repr(C)`, capabilities, señales, sockets, `statfs`, cuotas e
  identidad `SYSNAME="Linux"`. Reexporta solo los tipos neutrales que siguen en
  `kavrion-abi` (`Timespec`, escalares, `PeerCredentials`/`Ucred`, `CLOCK_*`,
  etc.); todos los layouts POSIX/Linux de tiempo, terminal, límites y señales
  (`Timeval`, `Itimerval`, `Itimerspec`, `Termios`, `WinSize`, `Rlimit`,
  `SignalfdSiginfo`, `UtsName`, `SigEvent`, `SockaddrIn`, `Stat`, `OpenHow`,
  `Statfs`, `CloneArgs`, `EpollEvent`, dirents...) son locales de
  `src/structs.rs`. Incluye `convert` y `personality`.
- **Adaptador kernel Linux**: `src/dispatch/` (136 archivos `.rs`), el antiguo
  `syscall/` del kernel, con los handlers de syscalls Linux sobre
  `kernel-services` (`process`, `fd`, `vfs`, `net`, `console_io`, `timer`,
  `poll_support`, `select`, `sysvipc`, `init`...). Viven aquí los wrappers
  finos que traducen `KernelError` a `-errno`, toda la uAPI Linux y las
  políticas/codecs extraídos de core/services/fs/net/gfx/drivers:
  - Red: `dispatch/net/{sockopt_uapi.rs,cmsg.rs,unix_addr.rs,netlink_uapi.rs,
    netlink/{wire,generic,uevent,route/**}}` (mapeos numéricos y wire de
    rtnetlink en `netlink/route/linux.rs`, codecs de ruta en `route/wire.rs` y
    `route/route_wire.rs`) y `dispatch/net.rs`, que instala hooks de netlink y
    el `pending_address_writer` para `sockaddr_un`/`sockaddr_in`.
  - Input/DRM/consola: `dispatch/io/{input.rs,input/{uapi,hid,firmware}.rs,
    drm/{uapi.rs,ioctl_numbers.rs,convert.rs,gem,kms,props,atomic,syncobj,wire,
    user,master}.rs,console.rs}`; `io::install_device_policy()` instala los
    números de nodo input 13/64, las rutas de firmware, los números DRM
    226/0/128 y los hooks de ciclo de vida/VT (master/auth en
    `io/drm/master.rs`), y `dispatch/io.rs` resuelve los ioctls `BLK*` con el
    helper neutral `fd_block_device`.
  - Proceso/exec/credenciales: `dispatch/process/{priority.rs,rlimit.rs,
    exec/{linux_elf.rs,auxv.rs,mod.rs},...}`, `exec_format.rs`,
    `dispatch/process.rs` y `dispatch/cred.rs`. `linux_elf.rs` posee el parseo
    ELF64 y la validación de `PT_INTERP`/W^X; `priority.rs` aporta la tabla CFS
    y el mapeo de `nice` con `set_priority_weight_hook`; `cred.rs` implementa
    `CredentialTransitions`; `process.rs` aplica las máscaras POSIX del wait
    status; `exec/mod.rs` instala la política W+X de mapeo (anónimo privado) y
    el umask por defecto `0o022`.
  - Montajes/FS: `dispatch/fs/{mount.rs,mount_api.rs,fd_seals.rs,meta.rs,
    mutate.rs,io.rs,...}`, `dispatch/mount_api.rs` y
    `dispatch/namespace.rs`. `fs/mount.rs` instala el layout raíz Linux, los
    montajes virtuales `proc`/`sysfs`/`devpts`/`cgroup2`, la limpieza de
    cgroup, las autorizaciones de mount/mknod/capability, el modo de nodo
    socket, el `FsContextHook` y la inyección de `mode=1777` en tmpfs cuando
    falta `mode=`; `fd_seals.rs` traduce `F_SEAL_*` a `SealSet`/`SealCodec`;
    `meta.rs` convierte los device numbers neutrales a `st_dev`/`st_rdev`
    Linux con `encode_linux_dev` y `mutate.rs` decodifica `dev_t` Linux en
    `mknod`/`mknodat` al `device_number` neutral.
  - Resto: `dispatch/misc.rs` (constantes `EFD_*` locales y `EventfdFlags`),
    `dispatch/namespace.rs` (mapeo de `nstype` Linux a `NamespaceKind`),
    poll/select (`dispatch/{poll.rs,select.rs}` con límite 1024 y rutas
    especiales), SysV IPC (`dispatch/sysvipc/{uapi,message,semaphore}.rs`), klog
    y time/rlimit. Viven aquí también el motor seccomp
    (`src/seccomp/{mod,abi,engine,tests}.rs`), el codec Linux del frame de señal
    (`src/signal_frame.rs`), `security_uapi/` (file caps/securebits/exec
    privilege), las vistas Linux `src/linux_views/` (`proc/`, `sysfs/`,
    `cgroup2/`, `devfs/`, `devpts/`, `kmsg.rs`, `uapi.rs`, con el parser Linux
    de `uevent` en `linux_views/sysfs/uevent.rs`, instaladas por
    `linux_views::install()`) y la política de entrada Linux
    `src/linux_entry.rs` (layout x86_64, `LINUX_FMASK=0x257fd5`, hook
    `int 0x80`, única instaladora de `AllowUser` y `install`/`uninstall`).
  - `dispatch/process/exec/{mod,linux_elf,auxv}.rs` implementa el formato de
    ejecución Linux: parseo/validación ELF64, `PT_INTERP`, prefijo de ficheros
    grandes, perfil `AT_*`/HWCAP/CLKTCK y stack SysV sobre los hooks neutrales
    `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook`; `exec_format.rs` mantiene
    `#!` y `BINPRM_BUF_SIZE`. El antiguo wrapper de producción
    `plan_main(&Elf64Header)` ya no existe en services (queda
    `plan_main_image` neutral). `dispatch::install_kernel_hooks()` registra
    result encoder, hooks de red, `io::install_device_policy()`, hooks de
    política seccomp, exec-formato (que instala montajes, prioridad CFS y umask
    `0o022`), `security_uapi`, `waitid`/`wait4`, signal-wait, signalfd,
    inotify, poll/select, SysV IPC y signal-frame en `kernel-services`.
- **Runtime Linux opcional**: `src/user_runtime/{rt,io,init}.rs` (feature
  `user-runtime`, activa por defecto) contiene el antiguo runtime Linux de
  `kernel-user` (wrappers `syscall`, E/S de consola y plan de init Linux). El
  crate `repos/user` (`kernel-user`) es ahora userland nativo KNA-1 sobre
  `kavrion-abi`, sin runtime Linux.

La feature `kernel-adapter` está activa por defecto y es la que aporta
`kernel-services`/`kernel-core` al crate (con `pub use kernel_services`) y
compila `dispatch/`, `linux_entry.rs`, `signal_frame.rs` y el motor seccomp; el
contrato `seccomp::abi` compila siempre. La feature `user-runtime` es
independiente de `kernel-adapter`. Para consumidores de biblioteca/kernel se
usa `default-features = false` (o solo `kernel-adapter`): queda el contrato
Linux sobre `kavrion-abi` sin `std` ni `unsafe` (`forbid` fuera de tests). El
crate es opcional en la composición del kernel: `repos/kernel` declara
`abi-linux` como dependencia opcional con `default-features = false, features =
["kernel-adapter"]` y solo la activa con la feature `abi-linux` (perfil
Arch-compat); el build por defecto es native-only y no la enlaza. `kernel-user`
ya no depende de `abi-linux`; su runtime Linux previo vive en
`abi_linux::user_runtime`.
El repo incluye el manifiesto instalable `abi-linux.toml` (schema 1,
`default = false`, feature `kernel-adapter`, runtime arch/systemd/hyprland/xpm y
conformance con `contract_tests=50`, `adapter_tests=761`, `signed=false`) y el
`PKGBUILD` de `kavrion-abi-linux` (provides `abi-linux`, depends
`kavrion-kernel`, instala `/usr/lib/kavrion/abis/abi-linux/manifest.toml`).

Suite de host: **811 tests** con el default (`kernel-adapter` + `user-runtime`:
50 de contrato + 761 de adaptador: dispatcher, seccomp, `signal_frame`,
`security_uapi`, `linux_views`, `linux_entry`, `user_runtime` y tests movidos
de servicios/fs/net/gfx) y **50 tests** con `--no-default-features` (solo
contrato standalone). El manifiesto `abi-linux.toml` está sincronizado en
50/761. El crate usa `kernel-services` como dev-dependency con la feature
`test-support` para exponer sus helpers de prueba.

| Documento | Contenido |
|---|---|
| [docs/contrato.md](docs/contrato.md) | Propósito, tabla de módulos, reglas y relación con `kavrion-abi`. |
| [docs/estado.md](docs/estado.md) | Estado del refactor, composición del kernel, límites y deuda. |
| [docs/uso.md](docs/uso.md) | Build, verificación y dependencia del workspace. |
| [docs/licencia.md](docs/licencia.md) | Licencia doble y referencias. |
| [docs/tecnica.md](docs/tecnica.md) | Decisiones de diseño, traducción, personalidad, cobertura y fases. |
| [docs/estructura.md](docs/estructura.md) | Árbol de `src/`, responsabilidades, mapa de módulos y límites. |

Índice completo: [docs/README.md](docs/README.md).

Licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor; ver
[LICENSE](LICENSE), [LICENSE-GPL-3.0](LICENSE-GPL-3.0) y
[COMMERCIAL.md](COMMERCIAL.md).
