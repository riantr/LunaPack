///|
test "folder helpers copy instead of mutating the model" {
  let folders = ["a", "b"]
  let added = append_folder(folders, "c")
  assert_eq(added.length(), 3)
  assert_eq(folders.length(), 2)
  let removed = remove_folder_at(added, 1)
  assert_eq(removed.length(), 2)
  assert_eq(removed[0], "a")
  assert_eq(removed[1], "c")
  let replaced = replace_folder_at(added, 1, "z")
  assert_eq(replaced[1], "z")
  assert_eq(added[1], "b")
}

///|
test "the initial model is empty and ready" {
  let model = initial_model()
  assert_eq(model.input_exe, "")
  assert_eq(model.output_exe, "")
  assert_eq(model.same_as_input, false)
  assert_eq(model.tab, "input")
  assert_eq(model.collapsed.length(), 0)
  assert_eq(model.busy, false)
  assert_eq(model.virtual_enabled, false)
  assert_eq(model.virtual_root, "C:\\virt")
  assert_eq(model.registry_json, "[]")
  assert_eq(model.folders.length(), 0)
}

///|
test "same-as-input keeps the output in step with the input" {
  let off = { ..initial_model(), input_exe: "a.exe", output_exe: "b.exe", }
  let on = toggled_same_as_input(off)
  assert_eq(on.same_as_input, true)
  assert_eq(on.output_exe, "a.exe")
  assert_eq(followed_output(on, "c.exe"), "c.exe")
  assert_eq(followed_output(off, "c.exe"), "b.exe")
  let back = toggled_same_as_input(on)
  assert_eq(back.same_as_input, false)
  assert_eq(back.output_exe, "a.exe")
}

///|
test "toggling a group folds it shut and opens it again" {
  let open = initial_model()
  let folded = toggled_collapsed(open, "VIRTUAL BOX")
  assert_eq(folded.collapsed.length(), 1)
  assert_eq(folded.collapsed.contains("VIRTUAL BOX"), true)
  let reopened = toggled_collapsed(folded, "VIRTUAL BOX")
  assert_eq(reopened.collapsed.length(), 0)
  let two = toggled_collapsed(toggled_collapsed(open, "STORAGE"), "OPTIONS")
  assert_eq(two.collapsed.length(), 2)
  let only = toggled_collapsed(two, "STORAGE")
  assert_eq(only.collapsed.length(), 1)
  assert_eq(only.collapsed.contains("OPTIONS"), true)
}

///|
test "turning same-as-input on without an input keeps the old output" {
  let on = toggled_same_as_input({ ..initial_model(), output_exe: "b.exe", })
  assert_eq(on.same_as_input, true)
  assert_eq(on.output_exe, "b.exe")
}

///|
fn startup_sample() -> @shared.StartupReply {
  {
    input_exe: "D:/apps/myapp.exe",
    output_exe: "D:/out/bundle.exe",
    file_dirs: ["D:/assets", "D:/docs"],
    cli_path: "D:/LunaPack.exe",
    launcher: "",
    compression: "gzip",
    name: "demo",
    version: "0.2.0",
    target_os: "linux",
    arch: "aarch64",
    virtual_enabled: true,
    virtual_root: "D:/virt",
    virtual_temp: "D:/virt/tmp",
    registry_json: "[]",
    runtime_image: "D:/lpvirt.dll",
    has_args: true,
  }
}

///|
test "forwarded command-line flags prefill the whole form" {
  let model = apply_startup(initial_model(), startup_sample())
  assert_eq(model.input_exe, "D:/apps/myapp.exe")
  assert_eq(model.output_exe, "D:/out/bundle.exe")
  assert_eq(model.folders.length(), 2)
  assert_eq(model.selected, 0)
  assert_eq(model.cli_path, "D:/LunaPack.exe")
  assert_eq(model.compression, "gzip")
  assert_eq(model.name, "demo")
  assert_eq(model.version, "0.2.0")
  assert_eq(model.target_os, "linux")
  assert_eq(model.arch, "aarch64")
  assert_eq(model.virtual_enabled, true)
  assert_eq(model.virtual_root, "D:/virt")
  assert_eq(model.runtime_image, "D:/lpvirt.dll")
  assert_eq(model.status.contains("Command line loaded"), true)
}

///|
test "an empty startup reply leaves the defaults untouched" {
  let before = initial_model()
  let after = apply_startup(before, {
    input_exe: "",
    output_exe: "",
    file_dirs: [],
    cli_path: "",
    launcher: "",
    compression: "",
    name: "",
    version: "",
    target_os: "",
    arch: "",
    virtual_enabled: false,
    virtual_root: "",
    virtual_temp: "",
    registry_json: "",
    runtime_image: "",
    has_args: false,
  })
  assert_eq(after.input_exe, before.input_exe)
  assert_eq(after.compression, before.compression)
  assert_eq(after.name, before.name)
  assert_eq(after.status, before.status)
  assert_eq(after.folders.length(), 0)
}

///|
test "empty forwarded fields keep values already in the form" {
  let seeded = {
    ..initial_model(),
    input_exe: "already.exe",
    compression: "lz4",
  }
  let after = apply_startup(seeded, {
    ..startup_sample(),
    input_exe: "",
    compression: "",
    has_args: true,
  })
  assert_eq(after.input_exe, "already.exe")
  assert_eq(after.compression, "lz4")
  assert_eq(after.output_exe, "D:/out/bundle.exe")
}
