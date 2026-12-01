use String;

use crate::{CommonEnv, ShellCmdApi};

/// RAM held by every process (kernel `DebugFreeMem`; needs the kernel's `debug-proc` feature).
/// A development aid: it names every process on the board.
#[derive(Debug)]
pub struct Mem {}

/// Kernel `PlatformCallAbi::DebugFreeMem`.
const DEBUG_FREE_MEM: usize = 1;

impl<'a> ShellCmdApi<'a> for Mem {
    cmd_api!(mem);

    fn process(&mut self, _args: String, _env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut page = xous::map_memory(None, None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W)?;
        // pages are backed when first touched; the kernel needs a physical page to write into
        unsafe { page.as_slice_mut::<u8>()[0] = 0 };
        let r = xous::rsyscall(xous::SysCall::PlatformSpecific(DEBUG_FREE_MEM, page.as_ptr() as usize, 0, 0, 0, 0, 0));
        // a `xous::PageBuf`: length (usize), then the text
        let bytes: &[u8] = unsafe { page.as_slice() };
        let len = (u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize).min(bytes.len() - 4);
        let text = String::from_utf8_lossy(&bytes[4..4 + len]).into_owned();
        xous::unmap_memory(page).ok();
        match r {
            Ok(_) => Ok(Some(text)),
            Err(e) => Ok(Some(format!("mem: the kernel refused ({:?}); it needs the debug-proc feature", e))),
        }
    }
}
