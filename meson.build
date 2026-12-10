project(
  'v380-restreamer',
  'c',
  version: '0.1.0',
  license: 'GPL-2.0-only',
  meson_version: '>= 1.4.0',
  default_options: [
    'c_std=c23',
    'buildtype=release',
    'warning_level=2', # -Wall -Wextra; the rest of the §16 set is added below
    'werror=true',
  ],
)

# Strict warning set per PLAN.md section 16; werror is on by default and CI
# passes -Dwerror=true explicitly as well.
add_project_arguments(
  [
    '-D_POSIX_C_SOURCE=200809L',
    '-Wpedantic', '-Wconversion', '-Wshadow',
    '-Wformat=2', '-Wundef', '-Wcast-qual', '-Wwrite-strings',
  ],
  language: 'c',
)

v380_inc = include_directories('include')
v380_threads = dependency('threads') # pthread_sigmask(3) in the loop
# AES-128-ECB and random bytes via EVP only (PLAN.md section 9).
v380_crypto = dependency('libcrypto', version: '>=3.0')
v380_version_define = '-DV380_VERSION="@0@"'.format(meson.project_version())

subdir('src')
subdir('tests')
