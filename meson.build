project('singularity-keyring', ['vala', 'c'],
  version: '0.2.0',
  meson_version: '>= 0.59.0'
)

i18n = import('i18n')
add_project_arguments('-DGETTEXT_PACKAGE="singularity-keyring"', language: 'c')
subdir('po')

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
  'src/main.vala',
  'src/service.vala',
  'src/collection.vala',
  'src/item.vala',
  'src/session.vala',
  'src/prompt.vala',
  'src/store.vala',
  'src/master.vala',
  'src/unlock_dialog.vala',
  'src/crypto.vapi',
  'src/crypto.c',
)

executable('singularity-keyring',
  sources,
  dependencies: [glib_dep, gio_dep, json_dep, gtk_dep, libsingularity_dep, gcrypt_dep, sodium_dep],
  include_directories: include_directories('src'),
  vala_args: ['--pkg=gio-unix-2.0'],
  c_args: ['-DG_LOG_DOMAIN="sk-keyring"'],
  install: true,
  install_dir: get_option('bindir'),
)

# D-Bus SESSION activation: the Secret Service is per-user and lives on the session
# bus, so it must NOT be a system service. Activating it via the session dbus-daemon
# (Exec=) rather than a `systemd --user` unit makes it start on first secrets request
# under any init (systemd today, sinit later) with no dependency on `systemd --user`.
service_conf = configuration_data()
service_conf.set('bindir', get_option('prefix') / get_option('bindir'))

configure_file(
  input: 'data/org.freedesktop.secrets.service.in',
  output: 'org.freedesktop.secrets.service',
  configuration: service_conf,
  install: true,
  install_dir: get_option('datadir') / 'dbus-1' / 'services',
)

install_data('data/dev.sinty.keyring.desktop',
  install_dir: get_option('datadir') / 'applications',
)
