// LunaPack CLI entry point.
//
// Two equivalent front ends are supported.
//
// 1. The `moonx` style, used when the package is published to Mooncakes:
//
//      moonx riantr/LunaPack@latest \
//        --input-exe=[input-exe-path] \
//        --output-exe=[output-exe-path] \
//        --Files=[Pack-Folder]
//
//    `--input-exe` is the application executable to distribute, `--Files` is a
//    folder of extra files to bundle with it (repeatable, and `--files` is the
//    same flag), and `--output-exe` is the produced single file. The result is
//    the input executable with a LunaPack archive appended, so it stays
//    runnable while carrying the bundled files.
//
// 2. Subcommands, which expose the full feature set:
//
//      lunapack pack   -i <input_dir> -o <output.appkg> [options]
//      lunapack unpack -i <package>   -o <dest_dir>    [--skip-scripts]
//      lunapack verify <package>
//      lunapack info   <package>
//
// 3. `--GUI`, which opens LunaPack Studio with the same flags already filled
//    in. Studio is part of this release, not a separate package; it is
//    downloaded on first use when it is not installed beside the CLI.
//
// Flags accept both `--flag=value` and `--flag value`.
//
// NOTE: in this MoonBit version `main` must return `Unit`, so process exit
// codes cannot be set. Status is reported on stdout:
//   "VERIFY OK" / "VERIFY FAILED" / "error: <msg>"

///|
/// One `--flag value` pair.
type Flag = (String, String)

///|
/// Parse `-f value`, `--flag=value` and `--flag value` pairs from `start`.
///
/// The leading dashes are stripped, so `-i` and `--input` both yield the key
/// "i" and "input" respectively.
fn parse_flags(args : ArrayView[String], start : Int32) -> Array[Flag] {
  let out = []
  let mut i = start
  while i < args.length() {
    // `i` only advances while `i < args.length()`, so `args[i]` is always a
    // valid index; the index is provably within the array bounds.
    let a = args[i]
    if a.has_prefix("-") && a.length() > 1 {
      // Skip the leading dashes.
      let mut key_start : Int32 = 0
      while key_start < a.length() && a[key_start] == '-' {
        key_start = key_start + 1
      }
      match a.find("=") {
        Some(pos) => {
          out.push((a[key_start:pos].to_owned(), a[pos + 1:].to_owned()))
          i = i + 1
        }
        None => {
          let key = a[key_start:].to_owned()
          if i + 1 < args.length() && !args[i + 1].has_prefix("-") {
            out.push((key, args[i + 1]))
            i = i + 2
          } else {
            out.push((key, "true"))
            i = i + 1
          }
        }
      }
    } else {
      i = i + 1
    }
  }
  out
}

///|
/// The value of the first occurrence of `key`, or "".
fn flag_value(flags : Array[Flag], key : String) -> String {
  for f in flags {
    if f.0 == key {
      return f.1
    }
  }
  ""
}

///|
/// Is `key` present at all?
///
/// A flag that switches something on does not need a value, and the parser
/// cannot tell a bare `--flag` from `--flag value`, so the presence of the
/// flag is what counts.
fn flag_has(flags : Array[Flag], key : String) -> Bool {
  for f in flags {
    if f.0 == key {
      return true
    }
  }
  false
}

///|
/// The value of the first of `keys` that is present, or "".
fn flag_value_any(flags : Array[Flag], keys : Array[String]) -> String {
  for k in keys {
    let v = flag_value(flags, k)
    if v != "" {
      return v
    }
  }
  ""
}

///|
/// Every folder of `--Files`, in the order the folders were given.
///
/// `--Files` and `--files` are one flag with two spellings, and the walk is
/// one pass over the arguments rather than two lists joined together: that is
/// what keeps the order of a command line that mixes the two, and the order is
/// the one thing a caller can see here.
fn file_dirs_of(flags : Array[Flag]) -> Array[String] {
  let out = []
  for f in flags {
    if f.0 == "Files" || f.0 == "files" {
      out.push(f.1)
    }
  }
  out
}

///|
/// The flags the tool knows.
///
/// A flag that is not in this list is a mistake, and a mistake that is
/// silently ignored is the worst kind: the command then does something
/// else than what was asked, and says nothing about it. `--input-file` for
/// instance is not `--input-exe`, and taking it for one would leave the
/// output path empty.
///
/// The one flag with two spellings is `--Files`: it is written with a capital
/// letter in this documentation and in every example, and a command line that
/// reaches for `--files` means the same thing. Both are listed here, so
/// neither is a mistake, and `file_dirs_of` reads the two as one flag.
fn known_flags() -> Array[String] {
  [
    "Files", "GUI", "arch", "at", "checksum-file", "cli", "compression", "compression-method",
    "days", "encryption", "encryption-method", "expected-sha256", "extracted", "features",
    "files", "gui", "i", "icon-verify", "input", "input-exe", "input-file", "launcher",
    "machine", "machine-id", "name", "no-auto-deps", "not-after", "not-before", "o",
    "os", "output", "output-exe", "output-file", "passphrase", "passphrase-file",
    "post-install", "pre-install", "public-key", "registry", "remote-url", "runtime",
    "secret-key", "serial", "signature", "skip-scripts", "subject", "version", "version-file",
    "virtual", "virtual-root", "virtual-temp", "no-virtual",
  ]
}

///|
/// The names of the flags of `flags` that the tool does not know.
///
/// The names come back in the order they were given, and each of them only
/// once.
fn unknown_flags(flags : Array[Flag]) -> Array[String] {
  let known = known_flags()
  let out = []
  for f in flags {
    if !known.contains(f.0) && !out.contains(f.0) {
      out.push(f.0)
    }
  }
  out
}

///|
/// The message that names the flags the tool does not know.
///
/// The flags the tool does know are named with their dashes, so that the
/// list can be read and used as it is.
fn unknown_flags_message(flags : Array[Flag]) -> String {
  let names = []
  for f in unknown_flags(flags) {
    names.push("--" + f)
  }
  let all = []
  for f in known_flags() {
    all.push("--" + f)
  }
  if names.length() == 1 {
    "unknown flag " + names[0] + " (the flags are: " + all.join(" ") + ")"
  } else {
    "unknown flags " +
    names.join(" ") +
    " (the flags are: " +
    all.join(" ") +
    ")"
  }
}

///|
/// Fail when a flag of `flags` is not one the tool knows.
fn check_flags(flags : Array[Flag]) -> Unit raise {
  if unknown_flags(flags).length() > 0 {
    fail(unknown_flags_message(flags))
  }
}

///|
/// The path the output of a command goes to, or an error when it is empty.
///
/// An empty path is what a mistyped flag leaves behind, and a command that
/// writes to it fails with a message about the file system instead of about
/// the flag that was wrong.
fn require_output(output : String, flag_name : String) -> String raise {
  if output == "" {
    fail("the output path is empty: " + flag_name + " must name a file")
  }
  output
}

///|
/// `text` with the spaces at both ends taken off.
fn strip_spaces(text : String) -> String {
  let mut start = 0
  let mut end = text.length()
  while start < end {
    let c = text[start]
    if c == ' ' || c == '\t' || c == '\r' {
      start = start + 1
    } else {
      break
    }
  }
  while end > start {
    let c = text[end - 1]
    if c == ' ' || c == '\t' || c == '\r' {
      end = end - 1
    } else {
      break
    }
  }
  text[start:end].to_owned()
}

///|
/// The version of a project file: the value of its `version` field.
///
/// `--version-file` names a `moon.mod` (or any file that says
/// `version = "1.2.3"`), so that a build does not have to lift the version
/// out of the file by hand before it packs. A field that is not there is an
/// error: a version that quietly became 0.1.0 is worse than one that stops
/// the command.
async fn version_from_file(path : String) -> String {
  let text = read_text_file(path) catch {
    err => fail("cannot read --version-file " + path + ": " + err.to_string())
  }
  for line in text.split("\n") {
    let t = strip_spaces(line.to_owned())
    if t.has_prefix("version") {
      let eq = t.find("=")
      match eq {
        Some(pos) => {
          let v = strip_spaces(t[pos + 1:].to_owned())
          if v.length() >= 2 && v[0] == '"' {
            return v[1:v.length() - 1].to_owned()
          }
          return v
        }
        None => ()
      }
    }
  }
  fail("--version-file " + path + " carries no version field")
}

///|
/// Write the SHA-256 checksum of the file at `path` to `checksum_path`.
///
/// One line, the digest, two spaces, the name of the file - the shape
/// `sha256sum -c` and the release tooling of a host read. A release that
/// carries its checksum needs no script of its own: the command that made
/// the file writes it next to the command that uploads it.
async fn write_checksum_file(path : String, checksum_path : String) -> Unit {
  let digest = sha256_hex(@fs.read_binary(path))
  @fs.write_text(checksum_path, digest + "  " + basename(path) + "\n")
  println("wrote the checksum of " + basename(path) + " to " + checksum_path)
}

///|
/// The steps that come after a file was written, from the flags.
///
/// `--checksum-file` writes the checksum of the file that was produced, and
/// `--icon-verify` reads the icon of a bundle back out of the written file.
async fn after_written(
  path : String,
  source_exe : String,
  flags : Array[Flag],
) -> Unit {
  let checksum_path = flag_value(flags, "checksum-file")
  if checksum_path != "" {
    write_checksum_file(path, checksum_path)
  }
  if flag_has(flags, "icon-verify") && source_exe != "" {
    // An application whose icon cannot be read is not an application
    // without one: the bundle keeps the icon of the launcher in that
    // case, and "icon verified" over nothing is a lie.
    if !source_has_icon(source_exe) {
      println(
        "the application carries no icon resource this tool can read: nothing was verified",
      )
    } else if !icon_roundtrip(source_exe, path) {
      fail(
        "the icon of the application did not make it into the bundle: " + path,
      )
    } else {
      println("icon verified: " + path + " carries the icon of " + source_exe)
    }
  }
}

///|
/// Does the application at `source` carry an icon resource this tool can
/// read?
///
/// An icon that cannot be read is not an icon that is absent: a bundle
/// made from such an application keeps the icon of the launcher, and the
/// honest answer to `--icon-verify` there is that there was nothing to
/// verify.
async fn source_has_icon(source : String) -> Bool {
  let a = @fs.read_binary(source) catch { _ => return false }
  let sa = parse_pe(a) catch { _ => return false }
  match extract_icon(sa) {
    Some(_) => true
    None => false
  }
}

///|
/// Does the bundle at `target` carry the icon resource of the application at
/// `source`?
///
/// The icon is written with the Windows resource API, which rewrites the file
/// it writes into, so the resource is read back from the written file and
/// compared with the one it was copied from. A bundle whose icon did not
/// arrive is refused here, at the command line that made it, rather than by
/// somebody who finds the launcher's icon on their desktop.
async fn icon_roundtrip(source : String, target : String) -> Bool {
  let a = @fs.read_binary(source) catch { _ => return false }
  let b = @fs.read_binary(target) catch { _ => return false }
  let sa = parse_pe(a) catch { _ => return false }
  let sb = parse_pe(b) catch { _ => return false }
  let ia = extract_icon(sa)
  match ia {
    None => false
    Some((gid, group, icons)) =>
      match extract_icon(sb) {
        None => false
        Some((gid2, group2, icons2)) => {
          if gid != gid2 || group != group2 || icons.length() != icons2.length() {
            return false
          }
          let mut ok = true
          let mut i = 0
          while i < icons.length() && ok {
            if icons[i] != icons2[i] {
              ok = false
            }
            i = i + 1
          }
          ok
        }
      }
  }
}

///|
/// The value of a header of a response, or "".
fn header_value_of(header : @http.ResponseHeader, key : String) -> String {
  match header.headers.get(key) {
    Some(v) => v
    None => ""
  }
}

///|
/// Download the package at `url` and write it to a file the verification can
/// read.
///
/// The bytes are written as they arrive, so a download that is cut short
/// leaves a short file, and the verification that follows says so - which is
/// the point: a package that arrived damaged is refused by the tool that
/// unpacks it, not by an error page of a host.
///
/// This is a native feature: it needs a runtime that can open a socket, so
/// the WebAssembly build of the tool refuses the flag rather than failing on
/// the first byte.
async fn downloaded_package(url : String) -> String {
  if !is_native_target() {
    fail(
      "--remote-url needs a native runtime: the WebAssembly build of this tool cannot open a socket",
    )
  }
  let dir = @fs.tmpdir(prefix="lunapack")
  let path = dir + "/download.bin"
  // A download that stops half way leaves a short file behind: it is
  // removed when the download fails, because the verification that follows
  // would refuse it anyway, and a partial file in the temporary folder of
  // the system is a file nobody asked for.
  let file = @fs.open(path, mode=WriteOnly, create_mode=CreateOrTruncate)
  errdefer @fs.remove(path, allow_missing=true)
  let mut current = url
  let mut hops = 0
  while hops < 6 {
    let (header, conn) = @http.get_stream(current)
    let code = header.code
    if code >= 300 && code < 400 {
      let location = header_value_of(header, "location")
      conn.skip_response_body()
      conn.close()
      if !location.has_prefix("http") {
        fail(
          "the download of " +
          url +
          " redirected to " +
          location +
          ", which is not an address this tool can follow",
        )
      }
      current = location
      hops = hops + 1
      continue
    }
    if code != 200 {
      conn.close()
      fail("the download of " + url + " returned HTTP " + code.to_string())
    }
    let mut chunk = conn.read()
    while chunk is Some(bytes) {
      file.write(bytes)
      chunk = conn.read()
    }
    file.close()
    conn.close()
    return path
  }
  fail("too many redirects while downloading " + url)
}

///|
/// Read the whole content of a file as UTF-8 text.
async fn read_text_file(path : String) -> String {
  let data = @fs.read_binary(path)
  utf8_bytes_to_string(data)
}

///|
/// The passphrase of the encryption, from a file or from the command line.
///
/// The file is the better choice: a passphrase that is given on the command
/// line can be seen by every process on the machine.
async fn read_passphrase(flags : Array[Flag]) -> String {
  let file = flag_value(flags, "passphrase-file")
  if file != "" {
    let text = read_text_file(file) catch {
      err => fail("cannot read the passphrase file: " + err.to_string())
    }
    // The line ending at the end of the file is not part of the passphrase.
    let mut end = text.length()
    while end > 0 {
      let c = text[end - 1]
      if c == '\n' || c == '\r' || c == ' ' || c == '\t' {
        end = end - 1
      } else {
        break
      }
    }
    return text[0:end].to_owned()
  }
  flag_value(flags, "passphrase")
}

///|
/// The encryption of the package, from the flags.
///
/// Returns None when the package is not to be encrypted.
async fn encryption_options(flags : Array[Flag]) -> EncryptionOptions? {
  let mut kind = flag_value(flags, "encryption-method")
  if kind == "" {
    kind = flag_value(flags, "encryption")
  }
  if kind == "" || kind == "none" {
    return None
  }
  if kind != METHOD_X25519 && kind != METHOD_PASSPHRASE {
    fail("--encryption-method must be x25519 or passphrase")
  }
  let public_key = flag_value(flags, "public-key")
  let passphrase = if kind == METHOD_PASSPHRASE {
    read_passphrase(flags)
  } else {
    ""
  }
  if kind == METHOD_X25519 && public_key == "" {
    fail("--encryption-method x25519 needs --public-key")
  }
  if kind == METHOD_PASSPHRASE && passphrase == "" {
    fail("--encryption-method passphrase needs --passphrase-file")
  }
  Some(
    new_encryption_options(kind, public_key, passphrase, PASSPHRASE_ITERATIONS),
  )
}

///|
/// The key of an encrypted package, from the flags.
///
/// Returns None when the package is not encrypted.
async fn package_key(flags : Array[Flag], m : Manifest) -> PackageKey? {
  match m.encryption {
    None => {
      // The package says that it is not encrypted. A key that was given
      // anyway says that the package is not the one it says it is, so it is
      // refused instead of being opened.
      if flag_value(flags, "secret-key") != "" ||
        flag_value(flags, "passphrase-file") != "" {
        fail(
          "the package says that it is not encrypted, but a key was given: the package was changed",
        )
      }
      None
    }
    Some(info) => {
      // The passphrase is needed in two places: for a package that is sealed
      // with one, and for a secret key file that one protects. The same
      // flag serves both.
      let passphrase = read_passphrase(flags)
      let secret = flag_value(flags, "secret-key")
      if info.method_name != METHOD_PASSPHRASE && secret == "" {
        fail("the package is encrypted: it needs --secret-key")
      }
      Some(recover_encryption(info, secret, passphrase))
    }
  }
}

///|
/// Build the pack options shared by both front ends.
async fn build_options(flags : Array[Flag]) -> PackOptions {
  let pre_path = flag_value(flags, "pre-install")
  let post_path = flag_value(flags, "post-install")
  let pre = if pre_path == "" {
    None
  } else {
    // An unreadable script is an error. Returning empty options would throw
    // away every other flag the caller gave, and the package would be built
    // with defaults while the command looked as though it had succeeded.
    let body = read_text_file(pre_path) catch {
      err => fail("cannot read --pre-install script: " + err.to_string())
    }
    Some(new_script(script_platform_of(pre_path), body))
  }
  let post = if post_path == "" {
    None
  } else {
    let body = read_text_file(post_path) catch {
      err => fail("cannot read --post-install script: " + err.to_string())
    }
    Some(new_script(script_platform_of(post_path), body))
  }
  // The compression method; `--compression` is the older name of the flag.
  let mut compression = flag_value(flags, "compression-method")
  if compression == "" {
    compression = flag_value(flags, "compression")
  }
  let (virtual_root, virtual_temp, seeds) = virtual_options(flags)
  // The version, from the command line or from a project file. The file is
  // read here so that every front end - the subcommands and the moonx form -
  // gets the same answer.
  let mut version = flag_value(flags, "version")
  if version == "" {
    let file = flag_value(flags, "version-file")
    if file != "" {
      version = version_from_file(file)
    }
  }
  let opts = new_pack_options(
    flag_value(flags, "name"),
    version,
    flag_value(flags, "os"),
    flag_value(flags, "arch"),
    pre,
    post,
    if compression == "" {
      "auto"
    } else {
      compression
    },
  )
  if virtual_root == "" {
    opts
  } else {
    with_virtual_layer(opts, virtual_root, virtual_temp, seeds)
  }
}

///|
fn usage() -> Unit {
  println("LunaPack - application distribution packer (MoonBit)")
  println("")
  println("usage (moonx):")
  println("  moonx riantr/LunaPack@latest --input-exe=[input-exe-path] \\")
  println("       --output-exe=[output-exe-path] --Files=[Pack-Folder]")
  println("")
  println("usage (native):")
  println("  lunapack pack   -i <input_dir> -o <output.appkg> [options]")
  println(
    "  lunapack bundle -i <exe> -o <output.exe> [--Files <dir>]... [options]",
  )
  println("  lunapack unpack -i <package>   -o <dest_dir> [--skip-scripts]")
  println("  lunapack verify <package> [--extracted <dir>]")
  println("  lunapack sign   <package> --secret-key <file> [--output <file>]")
  println("  lunapack info   <package>")
  println("  lunapack keygen --public-key <file> --secret-key <file>")
  println(
    "  lunapack license issue  --subject <s> --secret-key <file> [options]",
  )
  println("  lunapack license verify <license> --public-key <file>")
  println("  lunapack machine-id")
  println(
    "  lunapack --GUI [--input-file <exe>] [--output-file <exe>] [--Files <dir>]...",
  )
  println("")
  println("graphical front end:")
  println(
    "  --GUI                   open LunaPack Studio with the flags above filled in",
  )
  println(
    "                          (downloaded from this release on first use)",
  )
  println("")
  println("options:")
  println("  --input-exe <path>      application executable to distribute")
  println("  --output-exe <path>     produced single-file bundle")
  println(
    "  --Files <dir>           folder of files to bundle (repeatable; --files too)",
  )
  println(
    "  --no-auto-deps          do not add the libraries the program needs next to it",
  )
  println("  --input-file <path>     another name for --input-exe")
  println("  --output-file <path>    another name for --output-exe")
  println("  --name <name>           package name (default: input dir name)")
  println("  --version <version>     package version (default: 0.1.0)")
  println(
    "  --version-file <file>  package version, read from a moon.mod style file",
  )
  println("  --os <os>               target OS tag (default: detected)")
  println("  --arch <arch>           target arch tag (default: detected)")
  println("  --pre-install <file>    script executed before extraction")
  println("  --post-install <file>   script executed after extraction")
  println("  --compression-method <m> none | gzip | lz4 | auto (default: auto)")
  println(
    "  --launcher [file]       native launcher for the single file (default: this one)",
  )
  println(
    "                          give no file to download the launcher for this system automatically",
  )
  println(
    "  --runtime <file>        runtime a virtual bundle carries (default: lpvirt.dll beside the launcher)",
  )
  println(
    "  --checksum-file <file>  write the SHA-256 checksum of the output to <file>",
  )
  println(
    "  --icon-verify          read the icon of the bundle back and compare it with the application",
  )
  println("")
  println("verification:")
  println(
    "  --signature <file>      signature the host published for the package",
  )
  println(
    "  --public-key <file>     public key of the host that signed it (ed25519)",
  )
  println("  --expected-sha256 <hex> digest the host published for the package")
  println(
    "  --remote-url <url>     download the package from <url> and verify the bytes that arrived",
  )
  println("")
  println("encryption:")
  println("  --encryption-method <m>  x25519 | passphrase")
  println("  --public-key <file>      public key of the recipient (x25519)")
  println("  --secret-key <file>      secret key of the recipient")
  println("  --passphrase-file <file> file that holds the passphrase")
  println(
    "  --passphrase <text>      the passphrase (visible in the process list)",
  )
  println("")
  println("virtual bundles (Windows x64, preview):")
  println(
    "  --virtual [root]       run the payload in memory instead of unpacking it (preview)",
  )
  println("  --virtual-root <dir>  the root the virtual layer presents")
  println("  --virtual-temp <dir> where the layer keeps its scratch files")
  println(
    "  --registry <file>     registry values seeded before the program starts",
  )
  println(
    "                          preview: the fixtures pass; the limits of the I/O layer are open",
  )
  println("")
  println("licensing:")
  println("  --subject <text>        who or what the license is issued to")
  println(
    "  --machine <hex|*>       bind to a machine id (* = any, the default)",
  )
  println("  --days <n>              license valid for n days from now")
  println(
    "  --not-before <ms>       epoch ms before which the license is not valid",
  )
  println(
    "  --not-after <ms>        epoch ms after which the license has expired",
  )
  println("  --features <a,b,...>    labels the license grants")
  println("  --serial <id>           serial number (default: a random one)")
  println(
    "  --machine-id <hex>      id to check against (default: this machine)",
  )
  println("  --at <ms>               check at this time instead of now")
}

///|
/// The libraries next to the program that it needs, unless the caller said
/// not to.
///
/// The list is printed, because a bundle that quietly carries a file nobody
/// asked for is a bundle whose size nobody can explain.
async fn auto_dependency_files(
  exe : String,
  flags : Array[Flag],
) -> Array[String] {
  if flag_has(flags, "no-auto-deps") {
    return []
  }
  let found = discover_dependencies(exe)
  if found.length() == 0 {
    return []
  }
  println(
    "discovered " +
    found.length().to_string() +
    " dependencies next to the program:",
  )
  for f in found {
    println("  " + basename(f))
  }
  found
}

///|
/// The folders of `--Files`, checked.
///
/// A flag written without a path is a mistake, and the mistake has to be said
/// out loud: the path that the system gives back for a name that is not there
/// is not an answer anybody can use.
fn check_file_dirs(file_dirs : Array[String]) -> Unit raise {
  for d in file_dirs {
    // The parser puts the word "true" in a flag that was written without a
    // value, so that is the other way of writing the same mistake.
    if d == "" || d == "true" {
      fail("the path of --Files is empty: give the folder to carry")
    }
  }
}

///|
/// Bundle the program at `input_exe` into the file at `output_exe`.
///
/// The files the caller named are carried, and so are the libraries the
/// program needs from the folder it sits in: a bundle that carries only the
/// program starts and then stops with STATUS_DLL_NOT_FOUND. The flag
/// `--no-auto-deps` says that only the named files are carried.
async fn bundle_program(
  input_exe : String,
  output_exe : String,
  file_dirs : Array[String],
  flags : Array[Flag],
  opts : PackOptions,
) -> Unit {
  check_file_dirs(file_dirs)
  check_virtual_bundle(opts, flags)
  let extra = auto_dependency_files(input_exe, flags)
  bundle_with_files(
    input_exe,
    output_exe,
    file_dirs,
    extra,
    opts,
    resolve_launcher(flags),
    if opts.virtual_root == "" {
      ""
    } else {
      virtual_runtime_image(flags)
    },
  )
}

///|
/// The registry type a `--registry` entry asks for.
///
/// The long names are what the code reads, the short ones are what a person
/// writes. Anything else is refused rather than defaulted to a string: a value
/// that ends up in the hive with the wrong type is a bug the program will hit
/// later, far from the command line that caused it.
fn seed_kind(name : String) -> String raise {
  match name.to_lower() {
    "" | "sz" | "string" | "reg_sz" => "REG_SZ"
    "expand_sz" | "reg_expand_sz" => "REG_EXPAND_SZ"
    "dword" | "reg_dword" => "REG_DWORD"
    "binary" | "reg_binary" => "REG_BINARY"
    other => fail("--registry: unknown value type " + other)
  }
}

///|
/// The registry values a virtual package seeds before its program starts.
///
/// The file is a JSON object `{"values": [...]}` or a bare array. Each value
/// names the root, the key and the value, plus the payload that matches its
/// type — a `REG_DWORD` is a number and a `REG_BINARY` is hex, so neither has
/// to survive a trip through a string.
async fn registry_seeds_from(path : String) -> Array[RegSeed] {
  let text = read_text_file(path) catch {
    err => fail("cannot read --registry file: " + err.to_string())
  }
  let j = @json.parse(text) catch {
    err => fail("--registry file is not JSON: " + err.to_string())
  }
  let list = match j {
    Array(a) => a
    Object(_) =>
      match json_field(j, "values") {
        Some(v) =>
          match v {
            Array(a) => a
            _ => fail("--registry: \"values\" is not an array")
          }
        None =>
          fail("--registry: expected an array, or an object with \"values\"")
      }
    _ => fail("--registry: expected an array, or an object with \"values\"")
  }
  let seeds = []
  for v in list {
    let root = json_string_of(v, "root", "hkcr").to_lower()
    if root != "hkcr" && root != "hkcu" && root != "hklm" {
      fail("--registry: root must be hkcr, hkcu or hklm, not " + root)
    }
    let key = json_string_of(v, "key", "")
    if key == "" {
      fail("--registry: every value needs a key")
    }
    let name = json_string_of(v, "name", "")
    let kind = seed_kind(json_string_of(v, "kind", ""))
    let number_field = json_number_field(v, "number")
    let number = match number_field {
      Some(n) => n.to_int()
      None => 0
    }
    let data = json_string_of(v, "data", "")
    let text_value = json_string_of(v, "text", "")
    // A value of the wrong shape is caught here, where the file is named,
    // rather than in the hive where nothing is.
    if kind == "REG_DWORD" {
      match number_field {
        Some(_) => ()
        None => fail("--registry: a REG_DWORD needs \"number\"")
      }
    }
    if kind == "REG_BINARY" && data == "" {
      fail("--registry: a REG_BINARY needs \"data\" (lowercase hex)")
    }
    seeds.push(new_reg_seed(root, key, name, kind, text_value, number, data))
  }
  seeds
}

///|
/// The virtual layer asked for on the command line, if any.
///
/// `--virtual` on its own means "put the tree under the default root"; with a
/// value it names that root, and `--virtual-root` is the spelled-out form.
/// `--registry` adds the values that have to be there before the program
/// starts and implies the layer, because a seeded value nothing reads is a
/// crate with no label on it.
///
/// `--no-virtual` wins over everything else: a script that turns the layer off
/// should not also have to remove the flags that turned it on.
async fn virtual_options(
  flags : Array[Flag],
) -> (String, String, Array[RegSeed]) {
  if flag_has(flags, "no-virtual") {
    return ("", "", [])
  }
  // A bare `--virtual` parses to the string "true": it asks for the layer
  // without naming a directory. `--virtual=false` is the way a script turns it
  // off without dropping the flag it was set with.
  let mut root = if flag_has(flags, "virtual") {
    match flag_value(flags, "virtual") {
      "true" => "C:\\virt"
      "false" => ""
      other => other
    }
  } else {
    ""
  }
  let spelled = flag_value(flags, "virtual-root")
  if spelled != "" {
    root = spelled
  }
  let registry = flag_value(flags, "registry")
  if root == "" {
    if registry == "" {
      return ("", "", [])
    }
    // A registry file without a root still describes a virtual package; the
    // default root is what it gets.
    root = "C:\\virt"
  }
  let temp = flag_value(flags, "virtual-temp")
  let seeds = if registry == "" { [] } else { registry_seeds_from(registry) }
  (root, temp, seeds)
}

///|
/// The value of a JSON field that should be a string, or `dflt`.
fn json_string_of(obj : @json.Json, key : String, dflt : String) -> String {
  match json_field(obj, key) {
    Some(v) =>
      match v {
        String(s) => s
        _ => dflt
      }
    None => dflt
  }
}

///|
/// The value of a JSON field that should be a number, if it is one.
fn json_number_field(obj : @json.Json, key : String) -> Double? {
  match json_field(obj, key) {
    Some(v) =>
      match v {
        Number(n, ..) => Some(n)
        _ => None
      }
    None => None
  }
}

///|
/// Refuse a virtual bundle that the virtual launcher could not read.
///
/// The launcher is a small Windows program that reads raw and gzip entries and
/// has no key to decrypt anything with; a bundle built the other way would
/// start and die on its first file, far from the command line that produced
/// it. The launcher it needs is a different binary from the ordinary one,
/// because the ordinary one unpacks to a directory and has no code in common
/// with the runtime, so an automatic download cannot be the right answer here.
async fn check_virtual_bundle(opts : PackOptions, flags : Array[Flag]) -> Unit {
  if opts.virtual_root == "" {
    return
  }
  if opts.encryption is Some(_) {
    fail(
      "a virtual bundle cannot be encrypted yet: the launcher that runs it in memory has no key",
    )
  }
  if opts.compression.to_lower() == "lz4" {
    fail(
      "a virtual bundle stores its files raw or gzip: use --compression=gzip (or auto) instead of lz4",
    )
  }
  let spec = flag_value(flags, "launcher")
  if spec == "" || is_launcher_auto(spec) {
    fail(
      "a virtual bundle needs the virtual launcher: pass --launcher <lpvhost.exe>, " +
      "which is built by scripts/build_runtime_windows.ps1",
    )
  }
  ignore(virtual_runtime_image(flags))
}

///|
/// The runtime a virtual bundle carries inside itself.
///
/// It is not a separate file at run time: the launcher maps it out of the
/// bundle's own archive, which is why it is packed as an entry and covered by
/// that entry's checksum. The file still has to be somewhere when the bundle
/// is made, and the natural place is next to the launcher that will map it -
/// the two are built together by the same script.
async fn virtual_runtime_image(flags : Array[Flag]) -> String {
  let named = flag_value(flags, "runtime")
  if named != "" {
    if !@fs.exists(named) {
      eprintln("--runtime: " + named + " does not exist")
      fail("--runtime: the named runtime image does not exist")
    }
    return named
  }
  let launcher = flag_value(flags, "launcher")
  let dir = if launcher == "" { "" } else { dirname(launcher) }
  let guess = if dir == "" || dir == "." {
    "lpvirt.dll"
  } else {
    dir + "/lpvirt.dll"
  }
  if @fs.exists(guess) {
    return guess
  }
  eprintln(
    "a virtual bundle carries the runtime that runs it: " +
    guess +
    " is not there, so pass --runtime <lpvirt.dll>",
  )
  fail("a virtual bundle carries the runtime that runs it")
}

///|
/// The `moonx` style front end.
async fn do_flags(flags : Array[Flag]) -> Unit {
  let input_exe = flag_value_any(flags, ["input-exe", "input-file"])
  let output_exe = flag_value_any(flags, ["output-exe", "output-file"])
  let file_dirs = file_dirs_of(flags)
  if input_exe == "" && output_exe == "" && file_dirs.length() == 0 {
    usage()
    return
  }
  try {
    check_flags(flags)
    let base = build_options(flags)
    let name = if base.name == "" {
      if input_exe == "" {
        "app"
      } else {
        basename(input_exe)
      }
    } else {
      base.name
    }
    let opts = with_defaults(
      base,
      name,
      if base.version == "" {
        "0.1.0"
      } else {
        base.version
      },
      if base.os == "" {
        host_platform()
      } else {
        base.os
      },
      if base.arch == "" {
        default_arch()
      } else {
        base.arch
      },
    )
    let opts = match encryption_options(flags) {
      Some(e) => with_encryption(opts, e)
      None => opts
    }
    if input_exe == "" {
      // No executable given: write a plain archive instead.
      check_file_dirs(file_dirs)
      let first = if file_dirs.length() > 0 { file_dirs[0] } else { "." }
      pack(first, require_output(output_exe, "--output-exe"), opts)
    } else {
      bundle_program(
        input_exe,
        require_output(output_exe, "--output-exe"),
        file_dirs,
        flags,
        opts,
      )
    }
    after_written(output_exe, input_exe, flags)
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `pack` subcommand.
async fn do_pack(args : ArrayView[String]) -> Unit {
  let flags = parse_flags(args, 1)
  check_flags(flags) catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
      return
    }
  }
  let input = flag_value_any(flags, ["input", "i"])
  let output = flag_value_any(flags, ["output", "o"])
  if input == "" || output == "" {
    println("error: pack requires -i <input_dir> and -o <output.appkg>")
    usage()
    exit_with(1)
    return
  }
  let compression = flag_value_any(flags, ["compression-method", "compression"])
  if compression != "" &&
    compression != "none" &&
    compression != "gzip" &&
    compression != "lz4" &&
    compression != "auto" {
    println("error: --compression-method must be none, gzip, lz4 or auto")
    exit_with(1)
    return
  }
  try {
    let base = build_options(flags)
    let opts = with_defaults(
      base,
      if base.name == "" {
        basename(input)
      } else {
        base.name
      },
      if base.version == "" {
        "0.1.0"
      } else {
        base.version
      },
      if base.os == "" {
        host_platform()
      } else {
        base.os
      },
      if base.arch == "" {
        default_arch()
      } else {
        base.arch
      },
    )
    let opts = match encryption_options(flags) {
      Some(e) => with_encryption(opts, e)
      None => opts
    }
    pack(input, output, opts)
    after_written(output, "", flags)
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `bundle` subcommand.
///
/// It makes a single file that starts on its own: the program, the files it
/// needs and a launcher that unpacks them and starts the program.
async fn do_bundle(args : ArrayView[String]) -> Unit {
  let flags = parse_flags(args, 1)
  check_flags(flags) catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
      return
    }
  }
  let input = flag_value_any(flags, ["input", "i"])
  let output = flag_value_any(flags, ["output", "o"])
  if input == "" || output == "" {
    println("error: bundle requires -i <input_exe> and -o <output_exe>")
    usage()
    exit_with(1)
    return
  }
  try {
    let base = build_options(flags)
    let opts = with_defaults(
      base,
      if base.name == "" {
        basename(input)
      } else {
        base.name
      },
      if base.version == "" {
        "0.1.0"
      } else {
        base.version
      },
      if base.os == "" {
        host_platform()
      } else {
        base.os
      },
      if base.arch == "" {
        default_arch()
      } else {
        base.arch
      },
    )
    let opts = match encryption_options(flags) {
      Some(e) => with_encryption(opts, e)
      None => opts
    }
    bundle_program(input, output, file_dirs_of(flags), flags, opts)
    after_written(output, input, flags)
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `unpack` subcommand.
async fn do_unpack(args : ArrayView[String]) -> Unit {
  let flags = parse_flags(args, 1)
  check_flags(flags) catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
      return
    }
  }
  let input = flag_value_any(flags, ["input", "i"])
  let output = flag_value_any(flags, ["output", "o"])
  if input == "" || output == "" {
    println("error: unpack requires -i <package> and -o <dest_dir>")
    usage()
    exit_with(1)
    return
  }
  let skip = flag_has(flags, "skip-scripts")
  try {
    // A signature or a digest that the host published is checked before the
    // package is opened at all. The flags are honoured here as well as in
    // `verify`, because a flag that is accepted and then ignored is worse
    // than a flag that is refused: the user believes the package was
    // checked, and it was not.
    let signature_path = flag_value(flags, "signature")
    let public_path = flag_value(flags, "public-key")
    let expected = flag_value(flags, "expected-sha256")
    if signature_path != "" {
      let text = read_text_file(signature_path) catch {
        err => fail("cannot read the signature file: " + err.to_string())
      }
      let signature = match signature_from_text(text) {
        Some(s) => s
        None => fail("the signature file is not one")
      }
      if public_path == "" {
        fail(
          "a signature is checked against a public key: --public-key is missing",
        )
      }
      let public = load_signing_public_key(public_path)
      if !verify_package_signature(input, signature, public) {
        fail(
          "the signature of the package does not hold: the package is refused",
        )
      }
      println("the signature of the package holds")
    }
    if expected != "" {
      if !verify_package_digest(input, expected) {
        fail(
          "the digest of the package is not the one that was expected: the package is refused",
        )
      }
      println("the digest of the package is the one that was expected")
    }
    let m = read_package_manifest(input)
    let key = package_key(flags, m)
    unpack(input, output, !skip, key)
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `verify` subcommand.
///
/// `verify <package>` checks the package itself. `verify <package> --extracted
/// <dir>` also checks the files that are already in `dir` against the
/// fingerprints of the package.
///
/// `verify <package> --signature <file> --public-key <file>` checks the
/// signature that the host published next to the package, and
/// `verify <package> --expected-sha256 <digest>` checks the digest that the
/// host published. Both are the material of the host, so they are checked
/// before the package is opened at all.
///
/// `verify --remote-url <url>` downloads the package from the URL and
/// verifies the bytes that arrived, so a download that was damaged on the
/// way is refused by the same checks as a package that was.
async fn do_verify(args : ArrayView[String]) -> Unit {
  if args.length() < 2 {
    println("error: verify requires a package path")
    usage()
    exit_with(1)
    return
  }
  // A package that is verified from a URL is downloaded first, and the bytes
  // that arrive are what is verified. In that form the URL is the package,
  // and the positional argument is not read. The download sits outside the
  // try below, so that a verification which fails - for whatever reason -
  // still leaves nothing behind in the temporary folder of the system.
  let flags = parse_flags(args, 1)
  let remote = flag_value(flags, "remote-url")
  let pkg = if remote == "" {
    args[1]
  } else {
    // A download that cannot happen is refused in the shape every other
    // refusal of this tool takes: a message on stdout and an exit code,
    // not the uncaught error of the runtime.
    downloaded_package(remote) catch {
      err => {
        println("error: " + err.to_string())
        exit_with(1)
        args[1]
      }
    }
  }
  try {
    check_flags(flags)
    let signature_path = flag_value(flags, "signature")
    let public_path = flag_value(flags, "public-key")
    let expected = flag_value(flags, "expected-sha256")
    if signature_path != "" {
      let text = read_text_file(signature_path) catch {
        err => fail("cannot read the signature file: " + err.to_string())
      }
      let signature = match signature_from_text(text) {
        Some(s) => s
        None => fail("the signature file is not one")
      }
      if public_path == "" {
        fail(
          "a signature is checked against a public key: --public-key is missing",
        )
      }
      let public = load_signing_public_key(public_path)
      if !verify_package_signature(pkg, signature, public) {
        if remote != "" {
          @fs.remove(pkg, allow_missing=true)
        }
        println("VERIFY FAILED")
        exit_with(1)
        return
      }
      println("the signature of the package holds")
    }
    if expected != "" {
      if !verify_package_digest(pkg, expected) {
        if remote != "" {
          @fs.remove(pkg, allow_missing=true)
        }
        println("VERIFY FAILED")
        exit_with(1)
        return
      }
      println("the digest of the package is the one that was expected")
    }
    let extracted = flag_value(flags, "extracted")
    let m = read_package_manifest(pkg)
    let key = package_key(flags, m)
    let ok = verify(pkg, key)
    // The package and the extracted directory are two separate checks, and
    // both of them have to hold: a package that is damaged is not made whole
    // by an extracted directory that is intact.
    let extracted_ok = if extracted == "" {
      true
    } else {
      verify_extracted_dir(pkg, extracted)
    }
    // The bytes that were downloaded are not kept: they were verified for
    // themselves, and a half-downloaded file left in the temporary folder of
    // the system is a file nobody asked for.
    if remote != "" {
      @fs.remove(pkg, allow_missing=true)
    }
    if ok && extracted_ok {
      println("VERIFY OK")
    } else {
      println("VERIFY FAILED")
      exit_with(1)
    }
  } catch {
    err => {
      if remote != "" {
        @fs.remove(pkg, allow_missing=true)
      }
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `sign` subcommand.
///
/// It signs a package with the secret key and writes the signature next to
/// it, so that whoever holds the public key can tell that the package is
/// the one that was published.
async fn do_sign(args : ArrayView[String]) -> Unit {
  if args.length() < 2 {
    println("error: sign requires a package path")
    usage()
    exit_with(1)
    return
  }
  let flags = parse_flags(args, 1)
  check_flags(flags) catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
      return
    }
  }
  let secret_path = flag_value(flags, "secret-key")
  if secret_path == "" {
    println("error: sign requires --secret-key <file>")
    usage()
    exit_with(1)
    return
  }
  let output = flag_value(flags, "output")
  try {
    let passphrase = read_passphrase(flags)
    let secret = load_secret_key(secret_path, passphrase)
    let signature = sign_package(args[1], secret)
    let text = signature_to_text(signature)
    if output == "" {
      println(text)
    } else {
      @fs.write_text(output, text)
      println("wrote the signature to " + output)
    }
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `keygen` subcommand.
///
/// It makes a pair of keys: the public key goes to the machine that seals
/// the packages, the secret key to the machine that opens them.
async fn do_keygen(args : ArrayView[String]) -> Unit {
  let flags = parse_flags(args, 1)
  check_flags(flags) catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
      return
    }
  }
  let public_path = flag_value(flags, "public-key")
  let secret_path = flag_value(flags, "secret-key")
  if public_path == "" || secret_path == "" {
    println(
      "error: keygen requires --public-key <file> and --secret-key <file>",
    )
    usage()
    exit_with(1)
    return
  }
  try {
    let secret = random_bytes(32)
    let pair = public_key_pair(secret)
    save_public_key_pair(public_path, pair.encryption, pair.signing)
    let passphrase = read_passphrase(flags)
    if passphrase == "" {
      save_secret_key_raw(secret_path, secret)
    } else {
      save_secret_key(secret_path, secret, passphrase)
    }
    println("wrote the public key to " + public_path)
    println("wrote the secret key to " + secret_path)
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `info` subcommand.
async fn do_info(args : ArrayView[String]) -> Unit {
  if args.length() < 2 {
    println("error: info requires a package path")
    usage()
    exit_with(1)
    return
  }
  try {
    let flags = parse_flags(args, 1)
    check_flags(flags)
    let m = read_package_manifest(args[1])
    println("name:         " + m.name)
    println("version:      " + m.version)
    println("format:       v" + m.format_version.to_string())
    println("os/arch:      " + m.os + " / " + m.arch)
    println("checksum:     " + m.checksum_algo)
    println("compression:  " + m.compression)
    println("created_at:   " + m.created_at)
    println(
      "main program: " +
      (if m.main_program == "" { "-" } else { m.main_program }),
    )
    println(
      "scripts:      pre=" +
      (if m.pre_install is Some(_) { "yes" } else { "no" }) +
      " post=" +
      (if m.post_install is Some(_) { "yes" } else { "no" }),
    )
    println(
      "encryption:   " +
      (match m.encryption {
        Some(e) => e.method_name
        None => "none"
      }),
    )
    println("entries:      " + m.entries.length().to_string())
    match m.virtual_layer {
      Some(v) =>
        println(
          "virtual:      " +
          v.root +
          "  (" +
          v.files.length().to_string() +
          " files, " +
          v.registry.length().to_string() +
          " registry values)",
        )
      None => println("virtual:      none (unpacks to a directory)")
    }
    for e in m.entries {
      if is_reserved_entry(e.path) {
        println("runtime:      " + e.path + "  (" + e.size.to_string() + " B)")
      }
    }
    let mut total = 0L
    let mut stored = 0L
    for e in m.entries {
      total = total + e.size
      stored = stored + e.stored_size
      println(
        "  " +
        e.path +
        "  " +
        e.size.to_string() +
        " B  [" +
        e.codec +
        "]  " +
        e.checksum,
      )
      if e.md5 != "" {
        println("      md5  " + e.md5)
      }
    }
    println("total size:   " + total.to_string() + " B")
    println("stored size:  " + stored.to_string() + " B")
    if total > 0 {
      let pct = stored * 100L / total
      println("ratio:        " + pct.to_string() + "%")
    }
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `license` subcommand: issue a signed license, or check one.
async fn do_license(args : ArrayView[String]) -> Unit {
  if args.length() < 2 {
    println("error: license requires 'issue' or 'verify'")
    usage()
    exit_with(1)
    return
  }
  if args[1] == "issue" {
    do_license_issue(args)
  } else if args[1] == "verify" {
    do_license_verify(args)
  } else {
    println("error: license takes 'issue' or 'verify', not " + args[1])
    usage()
    exit_with(1)
  }
}

///|
/// The clock as epoch milliseconds, in a signed integer.
fn now_millis() -> Int64 {
  @env.now().reinterpret_as_int64()
}

///|
/// A decimal flag; an absent one is unbounded, a wrong one is an error.
fn decimal_flag(flags : Array[Flag], key : String) -> Int64 raise {
  let text = flag_value(flags, key)
  if text == "" {
    0L
  } else {
    match parse_decimal(text) {
      Some(v) => v
      None => fail("--" + key + " must be a decimal number")
    }
  }
}

///|
/// Issue a license: sign its fields with the secret key of the host.
async fn do_license_issue(args : ArrayView[String]) -> Unit {
  let flags = parse_flags(args, 2)
  check_flags(flags) catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
      return
    }
  }
  let subject = flag_value(flags, "subject")
  let secret_path = flag_value(flags, "secret-key")
  if subject == "" || secret_path == "" {
    println(
      "error: license issue requires --subject <text> and --secret-key <file>",
    )
    usage()
    exit_with(1)
    return
  }
  try {
    let mut machine = flag_value(flags, "machine")
    if machine == "" {
      machine = LICENSE_ANY_MACHINE
    }
    let mut serial = flag_value(flags, "serial")
    if serial == "" {
      serial = bytes_to_hex(random_bytes(16))
    }
    let not_before = decimal_flag(flags, "not-before")
    let explicit_after = flag_value(flags, "not-after")
    let days = flag_value(flags, "days")
    let mut not_after : Int64 = 0L
    if explicit_after != "" {
      not_after = match parse_decimal(explicit_after) {
        Some(v) => v
        None => fail("--not-after must be a decimal number")
      }
    } else if days != "" {
      let count = match parse_decimal(days) {
        Some(v) => v
        None => fail("--days must be a decimal number")
      }
      not_after = now_millis() + count * 86400000L
    }
    let lic = new_license(
      subject,
      machine,
      not_before,
      not_after,
      flag_value(flags, "features"),
      serial,
    )
    let passphrase = read_passphrase(flags)
    let secret = load_secret_key(secret_path, passphrase)
    let signed = match license_sign(lic, secret) {
      Some(s) => s
      None => fail("the license could not be signed")
    }
    let text = license_to_text(signed)
    let output = flag_value(flags, "output")
    if output == "" {
      println(text)
    } else {
      @fs.write_text(output, text)
      println("wrote the license to " + output)
    }
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// Check a license against the public key, an installation and the clock.
async fn do_license_verify(args : ArrayView[String]) -> Unit {
  if args.length() < 3 {
    println("error: license verify requires a license path")
    usage()
    exit_with(1)
    return
  }
  let flags = parse_flags(args, 2)
  check_flags(flags) catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
      return
    }
  }
  let public_path = flag_value(flags, "public-key")
  if public_path == "" {
    println("error: license verify requires --public-key <file>")
    usage()
    exit_with(1)
    return
  }
  try {
    let text = read_text_file(args[2]) catch {
      err => fail("cannot read the license file: " + err.to_string())
    }
    let lic = match license_from_text(text) {
      Some(l) => l
      None => fail("the file is not a license")
    }
    let public = load_signing_public_key(public_path)
    let mut machine_id = flag_value(flags, "machine-id")
    if machine_id == "" {
      machine_id = local_machine_id()
    }
    let at = {
      let t = flag_value(flags, "at")
      if t == "" {
        now_millis()
      } else {
        match parse_decimal(t) {
          Some(v) => v
          None => fail("--at must be a decimal number")
        }
      }
    }
    let check = license_verify(lic, public, machine_id, at)
    if check.valid {
      println("LICENSE OK")
      println("  subject:  " + lic.subject)
      println("  serial:   " + lic.serial)
      println(
        "  features: " +
        (if check.features.length() == 0 {
          "-"
        } else {
          check.features.join(", ")
        }),
      )
    } else {
      println("LICENSE FAILED: " + check.reason)
      exit_with(1)
    }
  } catch {
    err => {
      println("error: " + err.to_string())
      exit_with(1)
    }
  }
}

///|
/// The `machine-id` subcommand: the identifier a license is bound to.
fn do_machine_id() -> Unit {
  println(local_machine_id())
}

///|
async fn main {
  // A self-extracting bundle carries its payload inside this executable:
  // start the bundled program instead of acting as a command line tool.
  //
  // A bundle that is damaged is refused: the error is not swallowed, because
  // a bundle that cannot be unpacked is not a program without arguments.
  let launched = try_launch_self_extracting() catch {
    err => {
      eprintln("LunaPack: " + err.to_string())
      exit_with(1)
      true
    }
  }
  if launched {
    return
  }
  let argv = @env.args()[1:]
  if argv.length() == 0 {
    usage()
    return
  }
  // `--GUI` is a front end of its own: the flags that follow belong to the
  // window, not to a pack operation here.
  if wants_gui(argv) {
    launch_studio(argv)
    return
  }
  let first = argv[0]
  if first == "pack" {
    do_pack(argv)
  } else if first == "bundle" {
    do_bundle(argv)
  } else if first == "unpack" {
    do_unpack(argv)
  } else if first == "verify" {
    do_verify(argv)
  } else if first == "sign" {
    do_sign(argv)
  } else if first == "info" {
    do_info(argv)
  } else if first == "keygen" {
    do_keygen(argv)
  } else if first == "license" {
    do_license(argv)
  } else if first == "machine-id" {
    do_machine_id()
  } else if first == "--help" || first == "-h" || first == "help" {
    usage()
  } else {
    do_flags(parse_flags(argv, 0))
  }
}
