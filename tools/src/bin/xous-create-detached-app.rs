#[macro_use]
extern crate clap;

extern crate crc;

use std::fs::File;

use clap::{App, Arg};
use xous_tools::elf::read_minielf;
use xous_tools::tags::tfna::TfnA;
use xous_tools::tags::inif::IniF;
use xous_tools::tags::pnam::ProcessNames;
use xous_tools::utils::parse_u32;
use xous_tools::xous_arguments::XousArguments;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let matches = App::new("Xous Detached App Image Creator")
        .version(crate_version!())
        .author("Sean Cross <sean@xobs.io>")
        .author("bunnie <bunnie@baochip.com>")
        .about("Create a detached app image for Xous")
        .arg(
            Arg::with_name("inif")
                .short("f")
                .long("inif")
                .takes_value(true)
                .multiple(true)
                .number_of_values(1)
                .help("Initial program to load from FLASH"),
        )
        .arg(
            Arg::with_name("manifest")
                .long("manifest")
                .takes_value(true)
                .multiple(true)
                .number_of_values(1)
                .value_name("APP=FILE")
                .help("Signed Tiffin manifest (from tiffin-sign-app) for the --inif program named APP"),
        )
        .arg(
            Arg::with_name("output")
                .value_name("OUTPUT")
                .required(true)
                .help("Output file to store tag and init information"),
        )
        .arg(
            Arg::with_name("detached-offset")
                .long("detached-offset")
                .takes_value(true)
                .required(true)
                .help("Offset of a detached image from the main kernel image start")
                .value_name("Detached image offset"),
        )
        .get_matches();

    let mut process_names = ProcessNames::new();

    // There is no kernel in this image, so the RAM section has no meaning. Set to 0.
    let mut args = XousArguments::new(0, 0, 0);
    if let Some(offset) = matches.value_of("detached-offset") {
        // No page "fudge" here any more: XousArguments::write() now starts the payloads on the
        // page after the tags, which is where finalize() always assumed they were.
        let offset_u32 = parse_u32(offset).map_err(|_| "Cant parse detached-offset")?;
        args.set_detached_offset(offset_u32);
    }

    let mut pid = 1;

    if let Some(init_paths) = matches.values_of("inif") {
        for init_path in init_paths {
            let program_name = std::path::Path::new(init_path);
            process_names.set(
                pid,
                program_name
                    .file_stem()
                    .expect("program had no name")
                    .to_str()
                    .expect("program name is not valid utf-8"),
            );
            pid += 1;
            let init = read_minielf(init_path).expect("couldn't parse init file");
            args.add(IniF::new(init.entry_point, init.sections, init.program, init.alignment_offset));
        }
    }

    // Tiffin manifests, bound to their app by index. The code hash is checked here too, so a
    // stale manifest fails the build instead of leaving the app without an identity.
    let inifs: Vec<&str> = matches.values_of("inif").map(|v| v.collect()).unwrap_or_default();
    if let Some(specs) = matches.values_of("manifest") {
        for spec in specs {
            let (app, file) = spec.split_once('=').ok_or("--manifest takes APP=FILE")?;
            let index = inifs
                .iter()
                .position(|p| std::path::Path::new(p).file_stem().and_then(|s| s.to_str()) == Some(app))
                .ok_or_else(|| format!("--manifest {app}: no --inif program of that name"))?;
            let bytes = std::fs::read(file)?;
            let manifest =
                tiffin_manifest::Manifest::parse(&bytes).map_err(|e| format!("{file}: bad manifest ({e:?})"))?;
            if manifest.code_hash != xous_tools::tiffin::elf_code_hash(inifs[index])? {
                return Err(format!("{file}: code hash does not match {} (re-sign the app)", inifs[index]).into());
            }
            args.add(TfnA::new(index as u32, manifest));
        }
    }

    args.add(process_names);

    let output_filename = matches.value_of("output").expect("output filename not present");
    let f = File::create(output_filename)
        .unwrap_or_else(|_| panic!("Couldn't create output file {}", output_filename));
    args.write(&f).expect("Couldn't write to args");

    println!("Arguments: {}", args);
    println!("Image created in file {}", output_filename);
    Ok(())
}
