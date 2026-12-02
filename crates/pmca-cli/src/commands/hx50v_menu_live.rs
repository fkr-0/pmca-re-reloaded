//! Host-side deployment and launch of the HX50V live menu scanner.
//!
//! The scanner runs on the camera: PTRACE is local to the camera kernel and
//! cannot attach over USB. This command reuses PMCA's existing updater and
//! PlatformShell lifecycle, transferring a checked ARM EABI soft-float binary
//! to /tmp and executing one explicitly selected scanner subcommand.
use crate::*;

use pmca_usb::platform_shell::{PlatformShell, ShellEndpoint};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

const REMOTE_HELPER: &str = "/tmp/pmca-hx50v-menu-live";
const MAX_HELPER_BYTES: u64 = 32 * 1024 * 1024;
const EXIT_MARKER: &str = "__PMCA_HX50V_HELPER_EXIT=";
const EXIT_TAIL_BYTES: usize = 512;
const ARM_EABI5: u32 = 0x0500_0000;
const ARM_SOFT_FLOAT: u32 = 0x0000_0200;
const ARM_HARD_FLOAT: u32 = 0x0000_0400;

/// Deploy the checked ARM helper using PMCA's existing updater-shell callback,
/// then run one read/scan command through the platform shell tunnel.
pub(crate) fn hx50v_menu_live_command(
    l: &Localizer,
    binary: &Path,
    model: Option<&str>,
    fdat_file: Option<&Path>,
    fdat_dir: &Path,
    flash: bool,
    args: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let helper = read_arm_helper(binary)?;
    validate_helper_args(args)?;

    let request = pmca_app::updater::OpenRequest {
        model: model.map(str::to_owned),
        fdat_file: fdat_file.map(Path::to_path_buf),
        fdat_dir: fdat_dir.to_path_buf(),
        flash,
    };
    let mut sink = |event: pmca_app::ProgressEvent| println!("{}", event.message);
    if flash {
        warn_unsupported(l, pmca_app::devices::Capability::Updater);
    }
    let (payload, updater, already_updater) = pmca_app::updater::prepare(l, &request, &mut sink)?;
    let Some(mut updater) = pmca_app::firmware::enter_updater_mode(
        l,
        updater,
        &payload,
        already_updater,
        flash,
        &mut sink,
    )?
    else {
        return Err(Box::new(pmca_app::Error::Operation(l.tr("updater-flash-required"))));
    };

    println!("{} ({})", l.tr("updater-flashing"), binary.display());
    let command = helper_command(args);
    let mut launched = false;
    updater.write_firmware(
        &payload,
        Some(&mut |active| {
            let mut shell = PlatformShell::new(active.transport_mut());
            shell.start()?;

            let mut input = helper.as_slice();
            shell.write_file(REMOTE_HELPER, &mut input)?;

            let mut endpoint = CommandEndpoint::new(command.as_bytes().to_vec());
            let tunnel_result = shell.interactive_shell(&mut endpoint);
            let exit_status = endpoint.exit_status();
            let stop_result = shell.stop();
            tunnel_result?;
            stop_result?;
            match exit_status {
                Some(0) => {}
                Some(_) => return Err(pmca_usb::Error::Protocol("HX50V helper exited nonzero")),
                None => {
                    return Err(pmca_usb::Error::Protocol(
                        "HX50V helper exit status was not reported",
                    ));
                }
            }
            launched = true;
            Ok(())
        }),
    )?;
    updater.complete()?;
    if launched {
        println!("HX50V menu helper finished; uploaded copy remains at {REMOTE_HELPER}");
    }
    Ok(())
}

/// Read a regular, non-symlink file and require an ARM32 little-endian EABI5
/// soft-float executable. The camera must never receive a host ELF by mistake.
fn read_arm_helper(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(format!("helper must be a regular non-symlink file: {}", path.display()).into());
    }
    if metadata.len() < 52 || metadata.len() > MAX_HELPER_BYTES {
        return Err(format!("helper size is outside 52..={MAX_HELPER_BYTES} bytes").into());
    }

    let mut file = File::open(path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)?;
    if bytes.len() < 52 || bytes.len() as u64 > MAX_HELPER_BYTES {
        return Err(format!(
            "helper changed size while being read; refusing {} bytes",
            bytes.len()
        )
        .into());
    }
    if bytes.len() < 52 || &bytes[..4] != b"\x7fELF" {
        return Err("helper is not an ELF executable".into());
    }
    if bytes[4] != 1 || bytes[5] != 1 || bytes[6] != 1 {
        return Err("helper must be ELF32, little-endian, version 1".into());
    }
    let u16_at = |offset: usize| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
    let u32_at = |offset: usize| {
        u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
    };
    if u16_at(16) != 2 || u16_at(18) != 40 || u32_at(20) != 1 {
        return Err("helper must be an ARM ELF executable (ET_EXEC, EM_ARM)".into());
    }
    let flags = u32_at(36);
    if flags & 0xff00_0000 != ARM_EABI5
        || flags & ARM_SOFT_FLOAT == 0
        || flags & ARM_HARD_FLOAT != 0
    {
        return Err(format!("helper must use ARM EABI5 soft-float (e_flags=0x{flags:08x})").into());
    }
    Ok(bytes)
}

/// Restrict the remote command to the helper's supported CLI subcommands.
fn validate_helper_args(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.iter().any(|arg| arg.is_empty() || arg.contains('\0')) {
        return Err("helper arguments must be non-empty and contain no NUL bytes".into());
    }
    let Some(command) = args.first().map(String::as_str) else {
        return Err("select a helper command: scan-items, scan-word, walk-tree, swap-pointer, replace-references".into());
    };
    let valid = match command {
        "scan-items" => args.len() == 4,
        "scan-word" => args.len() == 5,
        "walk-tree" => args.len() == 3,
        "swap-pointer" => args.len() == 5 || (args.len() == 6 && args[5] == "--apply"),
        "replace-references" => {
            if args.len() < 6 {
                false
            } else {
                let mut index = 6;
                let mut saw_limit = false;
                let mut saw_apply = false;
                let mut valid = true;
                while index < args.len() {
                    match args[index].as_str() {
                        "--apply" if !saw_apply => {
                            saw_apply = true;
                            index += 1;
                        }
                        "--limit" if !saw_limit && index + 1 < args.len() => {
                            saw_limit = true;
                            valid &= args[index + 1]
                                .parse::<usize>()
                                .is_ok_and(|limit| (1..=64).contains(&limit));
                            index += 2;
                        }
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                valid
            }
        }
        _ => false,
    };
    if !valid {
        return Err(
            format!("invalid argument count/options for helper subcommand '{command}'").into()
        );
    }
    Ok(())
}

/// Quote every argument as one POSIX shell word. No caller text is interpreted
/// as shell syntax; all execution flows through the helper's own Clap parser.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn helper_command(args: &[String]) -> String {
    let quoted = args.iter().map(|arg| shell_quote(arg)).collect::<Vec<_>>().join(" ");
    format!(
        r#"chmod 700 {REMOTE_HELPER}; chmod_status=$?; if [ "$chmod_status" -ne 0 ]; then status=126; else {REMOTE_HELPER} {quoted}; status=$?; fi; echo {EXIT_MARKER}$status; exit "$status"
"#
    )
}
struct CommandEndpoint {
    input: Vec<u8>,
    offset: usize,
    output_tail: Vec<u8>,
}

impl CommandEndpoint {
    fn new(input: Vec<u8>) -> Self {
        Self { input, offset: 0, output_tail: Vec::new() }
    }

    fn exit_status(&self) -> Option<i32> {
        let output = String::from_utf8_lossy(&self.output_tail);
        output
            .lines()
            .rev()
            .find_map(|line| line.trim().strip_prefix(EXIT_MARKER)?.parse::<i32>().ok())
    }
}

impl ShellEndpoint for CommandEndpoint {
    fn try_read(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
        if self.offset == self.input.len() {
            return Ok(Some(0));
        }
        let count = buf.len().min(self.input.len() - self.offset);
        buf[..count].copy_from_slice(&self.input[self.offset..self.offset + count]);
        self.offset += count;
        Ok(Some(count))
    }

    fn try_write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(data)?;
        stdout.flush()?;
        self.output_tail.extend_from_slice(data);
        if self.output_tail.len() > EXIT_TAIL_BYTES {
            let remove = self.output_tail.len() - EXIT_TAIL_BYTES;
            self.output_tail.drain(..remove);
        }
        Ok(data.len())
    }

    fn close(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_words_are_quoted_without_interpreting_metacharacters() {
        assert_eq!(shell_quote("0x1234"), "'0x1234'");
        assert_eq!(shell_quote("a b;$(id)"), "'a b;$(id)'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn helper_command_reports_the_remote_exit_status() {
        let args = ["scan-items", "614", "0x10000", "0x20000"].map(str::to_owned);
        let command = helper_command(&args);
        assert!(command.contains("chmod_status=$?"));
        assert!(command.contains("/tmp/pmca-hx50v-menu-live 'scan-items' '614'"));
        assert!(command.contains(EXIT_MARKER));
        assert!(command.ends_with("exit \"$status\"\n"));
    }
    #[test]
    fn command_endpoint_extracts_exit_status_from_a_bounded_tail() {
        let mut endpoint = CommandEndpoint::new(Vec::new());
        endpoint.output_tail.extend_from_slice(b"some output\n");
        endpoint.output_tail.extend_from_slice(format!("{EXIT_MARKER}23\n").as_bytes());
        assert_eq!(endpoint.exit_status(), Some(23));
        endpoint.output_tail = vec![b'x'; EXIT_TAIL_BYTES + 1];
        endpoint.output_tail.drain(..1);
        assert_eq!(endpoint.output_tail.len(), EXIT_TAIL_BYTES);
        assert_eq!(endpoint.exit_status(), None);
    }
    #[test]
    fn helper_subcommands_have_explicit_shapes() {
        let args = |values: &[&str]| values.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(validate_helper_args(&args(&["scan-items", "614", "0x10000", "0x20000"])).is_ok());
        assert!(
            validate_helper_args(&args(&["scan-word", "614", "0x10000", "0x20000", "0x40e90ecc"]))
                .is_ok()
        );
        assert!(validate_helper_args(&args(&["walk-tree", "614", "0x40e90ecc"])).is_ok());
        assert!(
            validate_helper_args(&args(&[
                "swap-pointer",
                "614",
                "0x10000",
                "0x20000",
                "0x30000",
                "--apply"
            ]))
            .is_ok()
        );
        assert!(
            validate_helper_args(&args(&[
                "replace-references",
                "614",
                "0x10000",
                "0x20000",
                "0x30000",
                "0x40000",
                "--limit",
                "16",
                "--apply"
            ]))
            .is_ok()
        );
        assert!(validate_helper_args(&args(&["scan-items", "614"])).is_err());
        assert!(
            validate_helper_args(&args(&[
                "replace-references",
                "614",
                "0x10000",
                "0x20000",
                "0x30000",
                "0x40000",
                "16"
            ]))
            .is_err()
        );
        assert!(
            validate_helper_args(&args(&[
                "replace-references",
                "614",
                "0x10000",
                "0x20000",
                "0x30000",
                "0x40000",
                "--limit",
                "999"
            ]))
            .is_err()
        );
        assert!(validate_helper_args(&args(&["other", "614"])).is_err());
    }

    #[test]
    fn helper_elf_header_requires_arm_soft_float_eabi5() {
        let mut elf = vec![0u8; 52];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&40u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[36..40].copy_from_slice(&(ARM_EABI5 | ARM_SOFT_FLOAT).to_le_bytes());
        let dir = std::env::temp_dir().join(format!("pmca-hx50-live-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("helper");
        fs::write(&path, &elf).unwrap();
        assert!(read_arm_helper(&path).is_ok());

        elf[36..40].copy_from_slice(&(ARM_EABI5 | ARM_HARD_FLOAT).to_le_bytes());
        fs::write(&path, &elf).unwrap();
        assert!(read_arm_helper(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
