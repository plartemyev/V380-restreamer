# SPDX-License-Identifier: GPL-2.0-only
# Power-of-Ten rule gate. The gate reads the reviewed exceptions from
# tests/rules/exceptions.toml, so the data file is its configuration. The
# self-test proves on the fixtures that every class of violation is reported:
# a checker must not pass by being blind.
rules_check = find_program('check_rules.py')
test(
  'coding-rules-selftest',
  rules_check,
  args: ['--self-test', meson.current_source_dir() / 'fixtures'],
  workdir: meson.current_build_dir(),
  suite: 'rules',
)
test(
  'coding-rules',
  rules_check,
  args: [
    '--root',
    meson.project_source_root(),
    meson.project_source_root() / 'tests' / 'rules' / 'exceptions.toml',
    meson.project_source_root() / 'src',
    meson.project_source_root() / 'include',
  ],
  workdir: meson.current_build_dir(),
  suite: 'rules',
)
