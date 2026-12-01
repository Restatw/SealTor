//! The daemon's local endpoint, one per data directory, reachable only by the
//! user that owns it and never over the network:
//! - Unix: the socket `<data dir>/sealtor.sock`, mode 0600, and every peer's
//!   uid is checked against ours;
//! - Windows: the named pipe `\\.\pipe\sealtor-<hash of the data dir>`, whose
//!   ACL admits only the current user, remote clients refused.

use std::io;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

pub type BoxConn = Box<dyn Conn>;

/// Accepts connections from the local user.
pub struct Listener(imp::Listener);

impl Listener {
    /// Starts listening for `data_dir`. Fails with `AddrInUse` if a daemon
    /// is already serving it. Must be called inside a Tokio runtime.
    pub fn bind(data_dir: &Path) -> io::Result<Self> {
        imp::Listener::bind(data_dir).map(Self)
    }

    pub async fn accept(&mut self) -> io::Result<BoxConn> {
        self.0.accept().await
    }
}

/// Connects to the daemon serving `data_dir`. `NotFound` (or
/// `ConnectionRefused`) means none is running.
pub async fn connect(data_dir: &Path) -> io::Result<BoxConn> {
    imp::connect(data_dir).await
}

/// Where the endpoint for `data_dir` lives, for messages.
pub fn endpoint(data_dir: &Path) -> String {
    imp::endpoint(data_dir)
}

/// Whether `e` from [`connect`] just means that no daemon is running.
pub fn no_daemon(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused)
}

#[cfg(unix)]
mod imp {
    use super::BoxConn;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use tokio::net::{UnixListener, UnixStream};

    pub const SOCKET_NAME: &str = "sealtor.sock";

    fn path(data_dir: &Path) -> PathBuf {
        data_dir.join(SOCKET_NAME)
    }

    pub fn endpoint(data_dir: &Path) -> String {
        path(data_dir).display().to_string()
    }

    pub struct Listener {
        inner: UnixListener,
        path: PathBuf,
    }

    impl Listener {
        pub fn bind(data_dir: &Path) -> io::Result<Self> {
            let path = path(data_dir);
            if path.exists() {
                if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("a daemon is already listening on {}", path.display()),
                    ));
                }
                // Left behind by a daemon that did not shut down cleanly.
                std::fs::remove_file(&path)?;
            }
            let inner = UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self { inner, path })
        }

        pub async fn accept(&mut self) -> io::Result<BoxConn> {
            // SAFETY: geteuid has no arguments and cannot fail.
            let me = unsafe { libc::geteuid() };
            loop {
                let (stream, _) = self.inner.accept().await?;
                match stream.peer_cred() {
                    Ok(c) if c.uid() == me => return Ok(Box::new(stream)),
                    Ok(c) => tracing::warn!(uid = c.uid(), "refused a connection from another user"),
                    Err(e) => tracing::warn!("refused a connection: cannot check its user: {e}"),
                }
            }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    pub async fn connect(data_dir: &Path) -> io::Result<BoxConn> {
        Ok(Box::new(UnixStream::connect(path(data_dir)).await?))
    }
}

#[cfg(windows)]
mod imp {
    use super::BoxConn;
    use sha2::{Digest, Sha256};
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;
    use std::time::Duration;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub fn endpoint(data_dir: &Path) -> String {
        let dir = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        let hash = Sha256::digest(dir.to_string_lossy().to_lowercase().as_bytes());
        let hex: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
        format!(r"\\.\pipe\sealtor-{hex}")
    }

    /// A security descriptor that grants the current user, and nobody else,
    /// full access.
    struct OwnerOnly(*mut c_void);

    // SAFETY: the descriptor is immutable once built and freed only on drop.
    unsafe impl Send for OwnerOnly {}
    unsafe impl Sync for OwnerOnly {}

    impl OwnerOnly {
        fn new() -> io::Result<Self> {
            let sid = current_user_sid()?;
            let sddl: Vec<u16> = format!("D:P(A;;GA;;;{sid})").encode_utf16().chain([0]).collect();
            let mut sd: *mut c_void = std::ptr::null_mut();
            // SAFETY: `sddl` is NUL-terminated; on success `sd` is a LocalAlloc'd descriptor.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(sd))
        }

        fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.0,
                bInheritHandle: 0,
            }
        }
    }

    impl Drop for OwnerOnly {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0) };
        }
    }

    /// The current user's SID as a string (`S-1-5-21-…`).
    fn current_user_sid() -> io::Result<String> {
        // SAFETY: standard token query; every buffer is sized as the API asks
        // and every handle / allocation is released before returning.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
            let err = io::Error::last_os_error();
            CloseHandle(token);
            if ok == 0 {
                return Err(err);
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut s: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
                return Err(io::Error::last_os_error());
            }
            let n = (0..).take_while(|&i| *s.add(i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
            LocalFree(s.cast());
            Ok(sid)
        }
    }

    pub struct Listener {
        name: String,
        sd: OwnerOnly,
        next: NamedPipeServer,
    }

    impl Listener {
        fn create(name: &str, sd: &OwnerOnly, first: bool) -> io::Result<NamedPipeServer> {
            let mut sa = sd.attributes();
            // SAFETY: `sa` points at a descriptor that outlives the call.
            unsafe {
                ServerOptions::new()
                    .first_pipe_instance(first)
                    .reject_remote_clients(true)
                    .create_with_security_attributes_raw(name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast())
            }
        }

        pub fn bind(data_dir: &Path) -> io::Result<Self> {
            let name = endpoint(data_dir);
            let sd = OwnerOnly::new()?;
            // `first_pipe_instance` fails if anyone (a daemon, or another
            // user squatting on the name) already owns the pipe.
            let next = Self::create(&name, &sd, true).map_err(|e| match e.kind() {
                io::ErrorKind::PermissionDenied => io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("{name} is already in use (is a daemon running?)"),
                ),
                _ => e,
            })?;
            Ok(Self { name, sd, next })
        }

        pub async fn accept(&mut self) -> io::Result<BoxConn> {
            self.next.connect().await?;
            let fresh = Self::create(&self.name, &self.sd, false)?;
            Ok(Box::new(std::mem::replace(&mut self.next, fresh)))
        }
    }

    pub async fn connect(data_dir: &Path) -> io::Result<BoxConn> {
        let name = endpoint(data_dir);
        for _ in 0..100 {
            match ClientOptions::new().open(&name) {
                Ok(c) => return Ok(Box::new(c)),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("{name} stays busy")))
    }
}
