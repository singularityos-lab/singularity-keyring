project('singularity-keyring', 'c',
  version: '0.2.0',
  meson_version: '>= 0.59.0'
)

i18n = import('i18n')
add_project_arguments('-DGETTEXT_PACKAGE="singularity-keyring"', language: 'c')
subdir('po')

foundation_binary = get_option('foundation_binary')

if get_option('legacy_vala')
  add_languages('vala', native: false)

  glib_dep     = dependency('glib-2.0')
  gio_dep      = dependency('gio-2.0')
  json_dep     = dependency('json-glib-1.0')
  gtk_dep      = dependency('sit-1')

  libsingularity_dep = dependency('singularity-1.0',
    fallback: ['libsingularity', 'libsingularity_dep']
  )

  if not meson.is_subproject() and libsingularity_dep.type_name() == 'internal'
    libsingularity_vapi_dir = join_paths(meson.project_build_root(), 'subprojects', 'libsingularity')
    add_project_arguments(['--vapidir=' + libsingularity_vapi_dir], language: 'vala')
  endif

  # libgcrypt + libsodium are pure C deps. Wrap them via find_library so
  # valac does not try to load a Vala .vapi for them (which doesn't exist).
  cc = meson.get_compiler('c')
  gcrypt_lib   = cc.find_library('gcrypt', required: true)
  sodium_lib   = cc.find_library('sodium', required: true)
  gcrypt_dep   = declare_dependency(dependencies: [gcrypt_lib])
  sodium_dep   = declare_dependency(dependencies: [sodium_lib])

  sources = files(
    'legacy/src/main.vala',
    'legacy/src/service.vala',
    'legacy/src/collection.vala',
    'legacy/src/item.vala',
    'legacy/src/session.vala',
    'legacy/src/prompt.vala',
    'legacy/src/store.vala',
    'legacy/src/master.vala',
    'legacy/src/unlock_dialog.vala',
    'legacy/src/crypto.vapi',
    'singularity-keyring/native/crypto.c',
  )

  executable('singularity-keyring',
    sources,
    dependencies: [glib_dep, gio_dep, json_dep, gtk_dep, libsingularity_dep, gcrypt_dep, sodium_dep],
    include_directories: include_directories('singularity-keyring/native'),
    vala_args: ['--pkg=gio-unix-2.0'],
    c_args: ['-DG_LOG_DOMAIN="sk-keyring"'],
    install: true,
    install_dir: get_option('bindir'),
  )
elif foundation_binary == ''
  foundationc = find_program('foundationc')
  headers = run_command('pkg-config', '--cflags-only-I', 'gobject-2.0',
    check: true).stdout().strip()
  build_env = environment()
  build_env.prepend('CPATH', headers.replace('-I', '').replace(' ', ':'))
  run_command('foundation', 'package', 'prepare', meson.current_source_dir() / 'singularity-keyring', check: true)
  custom_target('singularity-keyring',
    output: 'singularity-keyring',
    command: [foundationc, 'build', meson.current_source_dir() / 'singularity-keyring',
              '--backend', 'llvm', '--native-link', 'sinty-system-core', '-o', '@OUTPUT@'],
    env: build_env,
    build_always_stale: true,
    build_by_default: true,
    install: true,
    install_dir: get_option('bindir')
  )
else
  install_data(foundation_binary,
    rename: 'singularity-keyring',
    install_mode: 'rwxr-xr-x',
    install_dir: get_option('bindir')
  )
endif

if get_option('pam')
  pam_dir = get_option('pam_dir')
  if pam_dir == ''
    pam_dir = get_option('libdir') / 'security'
  endif
  shared_module('pam_singularity_keyring',
    'pam/pam_singularity_keyring.c',
    name_prefix: '',
    c_args: ['-D_GNU_SOURCE'],
    dependencies: meson.get_compiler('c').find_library('pam'),
    install: true,
    install_dir: pam_dir,
  )
endif

# D-Bus SESSION activation: the Secret Service is per-user and lives on the session
# bus, so it must NOT be a system service. Activating it via the session dbus-daemon
# (Exec=) rather than a `systemd --user` unit makes it start on first secrets request
# under any init (systemd today, sinit later) with no dependency on `systemd --user`.
service_conf = configuration_data()
service_conf.set('bindir', get_option('prefix') / get_option('bindir'))

service_dir = get_option('service_dir')
if service_dir == ''
  service_dir = get_option('datadir') / 'dbus-1' / 'services'
else
  service_conf.set('service_dir', service_dir)
  configure_file(
    input: 'data/singularity-keyring.conf.in',
    output: 'singularity-keyring.conf',
    configuration: service_conf,
    install: true,
    install_dir: get_option('datadir') / 'dbus-1' / 'session.d',
  )
endif

configure_file(
  input: 'data/org.freedesktop.secrets.service.in',
  output: 'org.freedesktop.secrets.service',
  configuration: service_conf,
  install: true,
  install_dir: service_dir,
)

install_data('data/dev.sinty.keyring.desktop',
  install_dir: get_option('datadir') / 'applications',
)

install_subdir('guide/C',
  install_dir: get_option('datadir') / 'singularity' / 'help'
)
