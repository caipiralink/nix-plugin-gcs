project(
  'nix-plugin-gcs',
  'cpp',
  version : '0.1.0',
  license : 'LGPL-2.1-or-later',
  meson_version : '>= 1.1',
  default_options : [
    'cpp_std=c++23',
    'warning_level=2',
    'buildtype=release',
  ],
)

# Nix 2.35 is the first release that distinguishes HTTP 401 from 404 in FileTransfer.
nix_store = dependency('nix-store', version : '>= 2.35')
nlohmann_json = dependency('nlohmann_json')

# Plugins resolve Nix symbols from the host process, so use headers only and do not link libnixstore.
shared_module(
  'nix-plugin-gcs',
  'src/gcs.cc',
  dependencies : [
    nix_store.partial_dependency(compile_args : true, includes : true),
    nlohmann_json,
  ],
  install : true,
  install_dir : get_option('libdir') / 'nix' / 'plugins',
)

if get_option('tests')
  nix_util = dependency('nix-util', version : '>= 2.35')
  unit = executable(
    'unit-tests',
    'test/unit.cc',
    include_directories : include_directories('src'),
    dependencies : [nix_util, nlohmann_json],
  )
  test('unit', unit)
endif
