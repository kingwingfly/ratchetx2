//! The icons of the buttons that need no words: outlines on a 24-pixel grid, which the stylesheet
//! strokes in the button's color, so that they take its hover, primary and disabled looks.

use leptos::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    /// A paper plane.
    Send,
    /// A paper clip.
    Attach,
    Lock,
    /// A pencil on a sheet: a new chat.
    Compose,
    /// Two arrows chasing each other round.
    Sync,
    Key,
    /// A gear: settings.
    Settings,
    /// A pulse line: recent activity log.
    Activity,
    Info,
    Close,
    Back,
    Download,
    /// Two sheets, one over the other.
    Copy,
    /// Three finder squares and data modules: a QR code.
    QrCode,
    /// A person with an arrow: share a contact to another chat.
    ShareContact,
    Tick,
    /// Play: an upload goes on.
    Resume,
    Previous,
    Next,
    Up,
    Down,
    /// Corners out, and in.
    FullScreen,
    LeaveFullScreen,
    /// A presentation board, and a page of text.
    Slides,
    Document,
    /// A chat's files.
    Folder,
    /// A framed landscape: photo/image.
    Photo,
    /// A camera frame: video.
    Video,
    /// Two notes: audio.
    Music,
    /// A bin: delete.
    Delete,
    /// A telephone handset: audio call.
    Phone,
    /// A slashed handset: hang up / decline.
    PhoneOff,
    /// A handset with an incoming arrow: incoming call.
    PhoneIncoming,
    /// A handset with a missed indicator: missed / failed call.
    PhoneMissed,
    /// A microphone: voice message / unmuted.
    Mic,
    /// A slashed microphone: muted.
    MicOff,
    /// A slashed camera: camera off.
    VideoOff,
    /// A camera frame with opposing flip arrows: switch front/rear camera.
    SwitchCamera,
    /// A display with an upward arrow: screen sharing.
    ScreenShare,
    /// A slashed display: stop screen sharing.
    ScreenShareOff,
    /// Inward arrow / collapse: minimize call view.
    Minimize,
    /// Outward arrow / expand: expand minimized call view.
    Maximize,
    /// A shield with a checkmark: Pure-PQC E2EE verification.
    ShieldCheck,
    /// Two vertical bars: pause playback.
    Pause,
    /// Horizontal sliders: audio/video device picker.
    Sliders,
    /// A speaker cone with sound waves: audio output device.
    Speaker,
    /// Nested window inside a screen: browser Picture-in-Picture.
    Pip,
    /// Speech bubble: jump to in-call chat.
    Chat,
    /// Framed inset rectangle: fit whole video frame (`object-fit: contain`).
    FitContain,
    /// Outward arrows inside a frame: fill video frame (`object-fit: cover`).
    FitCover,
    /// Slashed eye: hide self-view preview.
    EyeOff,
    /// Open eye: restore hidden self-view preview.
    Eye,
    /// Opposing horizontal arrows: swap stage video stream.
    Swap,
    /// How far a message got, as Telegram shows it: one tick, sent, and two, read, as wide as
    /// one; three, its attachment downloaded; a clock, waiting to be sent; and a mark, that it
    /// could not be.
    Sent,
    Read,
    Downloaded,
    Pending,
    Failed,
}

impl Icon {
    fn paths(self) -> &'static [&'static str] {
        match self {
            Self::Send => &["M21 3 10.5 13.5", "M21 3l-6.5 18-4-7.5-7.5-4z"],
            Self::Attach => &[
                "M20.5 11.5l-8.2 8.2a5 5 0 0 1-7.1-7.1l8.6-8.6a3.3 3.3 0 0 1 4.7 4.7l-8.6 8.6a1.7 1.7 0 0 1-2.4-2.4l7.9-7.9",
            ],
            Self::Lock => &[
                "M6 11h12a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2z",
                "M8 11V7a4 4 0 0 1 8 0v4",
            ],
            Self::Compose => &[
                "M12 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-6",
                "M17.5 3.5a2.1 2.1 0 0 1 3 3L12 15l-4 1 1-4z",
            ],
            Self::Sync => &[
                "M20 11a8 8 0 0 0-14.3-4.9L4 8",
                "M4 3v5h5",
                "M4 13a8 8 0 0 0 14.3 4.9L20 16",
                "M20 21v-5h-5",
            ],
            Self::Key => &[
                "M10.6 13.4a4.5 4.5 0 1 1-6.4 6.4 4.5 4.5 0 0 1 6.4-6.4z",
                "M10.6 13.4 20 4",
                "M16.5 7.5l3 3",
                "M14 10l2 2",
            ],
            Self::Settings => &[
                "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
                "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z",
            ],
            Self::Activity => &["M3 12h4l3-7 4 14 3-7h4"],
            Self::Info => &[
                "M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z",
                "M12 11v6",
                "M12 7.5v.01",
            ],
            Self::Close => &["M6 6l12 12", "M18 6 6 18"],
            Self::Sent => &["M6.5 6.5l3 3L16 3"],
            // The second tick's foot goes behind the first.
            Self::Read => &["M1.5 6.5l3 3L11 3", "M7.8 7.8l1.7 1.7L16 3"],
            Self::Downloaded => &[
                "M1.5 6.5l3 3L11 3",
                "M7.8 7.8l1.7 1.7L16 3",
                "M12.8 7.8l1.7 1.7L21 3",
            ],
            Self::Pending => &["M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z", "M12 7v5l3 2"],
            Self::Failed => &[
                "M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z",
                "M12 7.5v5.5",
                "M12 16.5v.01",
            ],
            Self::Folder => {
                &["M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"]
            }
            Self::Photo => &[
                "M5 5h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z",
                "M8.5 10.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z",
                "M21 15l-4.5-4.5L9 18",
                "M12 15l-2.5-2.5L5 17",
            ],
            Self::Video => &[
                "M4 7h10a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2z",
                "M16 10.5l5-2.5v8l-5-2.5z",
            ],
            Self::Music => &[
                "M9 18V5l12-2v13",
                "M9 18a3 3 0 1 1-6 0 3 3 0 0 1 6 0z",
                "M21 16a3 3 0 1 1-6 0 3 3 0 0 1 6 0z",
            ],
            Self::Delete => &[
                "M4 7h16",
                "M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2",
                "M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12",
                "M10 11v6",
                "M14 11v6",
            ],
            Self::Back => &["M19 12H5", "M11 6l-6 6 6 6"],
            Self::Download => &["M12 4v11", "M7 10l5 5 5-5", "M5 20h14"],
            Self::Copy => &[
                "M11 9h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2z",
                "M15 9V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4",
            ],
            Self::QrCode => &[
                "M3 3h6v6H3z",
                "M15 3h6v6h-6z",
                "M3 15h6v6H3z",
                "M15 15h2v2",
                "M21 15v.01",
                "M15 21v.01",
                "M19 21h2v-2",
            ],
            Self::ShareContact => &[
                "M9 11.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z",
                "M3 20a6 6 0 0 1 12 0",
                "M16 11h5",
                "M18.5 8.5 21 11l-2.5 2.5",
            ],
            Self::Tick => &["M4 12.5l5 5L20 6.5"],
            Self::Resume => &["M7 4.5v15l12-7.5z"],
            Self::Previous => &["M15 6l-6 6 6 6"],
            Self::Next => &["M9 6l6 6-6 6"],
            Self::Up => &["M6 15l6-6 6 6"],
            Self::Down => &["M6 9l6 6 6-6"],
            Self::FullScreen => &[
                "M4 9V5a1 1 0 0 1 1-1h4",
                "M15 4h4a1 1 0 0 1 1 1v4",
                "M20 15v4a1 1 0 0 1-1 1h-4",
                "M9 20H5a1 1 0 0 1-1-1v-4",
            ],
            Self::LeaveFullScreen => &[
                "M9 4v4a1 1 0 0 1-1 1H4",
                "M20 9h-4a1 1 0 0 1-1-1V4",
                "M15 20v-4a1 1 0 0 1 1-1h4",
                "M4 15h4a1 1 0 0 1 1 1v4",
            ],
            Self::Slides => &[
                "M3 4h18",
                "M4 4v11a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V4",
                "M12 16v4",
                "M8 20h8",
            ],
            Self::Document => &[
                "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z",
                "M14 3v5h5",
                "M9 13h6",
                "M9 17h6",
            ],
            Self::Phone => &[
                "M22 16.92v3a2 2 0 0 1-2.18 2 19.8 19.8 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.8 19.8 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z",
            ],
            Self::PhoneOff => &[
                "M10.68 13.31a16 16 0 0 0 3.41 2.6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92v3a2 2 0 0 1-2.18 2 19.8 19.8 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.8 19.8 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91",
                "M3 3l18 18",
            ],
            Self::PhoneIncoming => &[
                "M16 3v5h5",
                "M21 3l-5 5",
                "M22 16.92v3a2 2 0 0 1-2.18 2 19.8 19.8 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.8 19.8 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z",
            ],
            Self::PhoneMissed => &[
                "M21 4l-6 6",
                "M15 4l6 6",
                "M22 16.92v3a2 2 0 0 1-2.18 2 19.8 19.8 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.8 19.8 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z",
            ],
            Self::Mic => &[
                "M12 3a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V6a3 3 0 0 0-3-3z",
                "M19 11a7 7 0 0 1-14 0",
                "M12 18v3",
                "M8 21h8",
            ],
            Self::MicOff => &[
                "M9 9v3a3 3 0 0 0 5.12 2.12",
                "M15 9.34V6a3 3 0 0 0-5.68-1.33",
                "M17 16.95A7 7 0 0 1 5 11",
                "M19 11a7 7 0 0 1-.11 1.23",
                "M12 18v3",
                "M8 21h8",
                "M3 3l18 18",
            ],
            Self::VideoOff => &[
                "M16 10.5l5-2.5v8l-5-2.5",
                "M10.5 7H14a2 2 0 0 1 2 2v1.5",
                "M16 16a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2h1",
                "M3 3l18 18",
            ],
            Self::SwitchCamera => &[
                "M11 19H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5",
                "M13 5h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2h-5",
                "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
                "M18 22l-3-3 3-3",
                "M6 2l3 3-3 3",
            ],
            Self::ScreenShare => &[
                "M4 4h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z",
                "M8 21h8",
                "M12 18v3",
                "M12 14V8",
                "M9 11l3-3 3 3",
            ],
            Self::ScreenShareOff => &[
                "M13 4h7a2 2 0 0 1 2 2v9a2 2 0 0 1-.5 1.32",
                "M18 18H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h1",
                "M8 21h8",
                "M12 18v3",
                "M3 3l18 18",
            ],
            Self::Minimize => &["M5 12h14", "M9 16l3 3 3-3"],
            Self::Maximize => &["M15 4h5v5", "M9 20H4v-5", "M20 4l-6 6", "M4 20l6-6"],
            Self::ShieldCheck => &[
                "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
                "M9 12l2 2 4-4",
            ],
            Self::Pause => &["M7 5h3v14H7z", "M14 5h3v14h-3z"],
            Self::Sliders => &[
                "M4 7h6",
                "M14 7h6",
                "M10 5v4",
                "M4 17h10",
                "M18 17h2",
                "M14 15v4",
                "M4 12h2",
                "M10 12h10",
                "M6 10v4",
            ],
            Self::Speaker => &[
                "M11 5L6 9H2v6h4l5 4V5z",
                "M15.54 8.46a5 5 0 0 1 0 7.07",
                "M19.07 4.93a10 10 0 0 1 0 14.14",
            ],
            Self::Pip => &[
                "M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z",
                "M13 11h5a1 1 0 0 1 1 1v3a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1v-3a1 1 0 0 1 1-1z",
            ],
            Self::Chat => &[
                "M21 11.5a8.5 8.5 0 0 1-8.5 8.5 8.6 8.6 0 0 1-3.8-.9L3 21l1.9-5.7A8.5 8.5 0 1 1 21 11.5z",
            ],
            Self::FitContain => &[
                "M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z",
                "M8 9h8v6H8z",
            ],
            Self::FitCover => &[
                "M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z",
                "M10 12H6",
                "M8 10l-2 2 2 2",
                "M14 12h4",
                "M16 10l2 2-2 2",
            ],
            Self::EyeOff => &[
                "M17.94 17.94A10.94 10.94 0 0 1 12 20c-6.5 0-10-8-10-8a20.5 20.5 0 0 1 5.06-6.94",
                "M9.9 4.24A10.6 10.6 0 0 1 12 4c6.5 0 10 8 10 8a20.6 20.6 0 0 1-2.88 4.44",
                "M14.12 14.12a3 3 0 1 1-4.24-4.24",
                "M3 3l18 18",
            ],
            Self::Eye => &[
                "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z",
                "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
            ],
            Self::Swap => &["M7 8h13", "M16 4l4 4-4 4", "M17 16H4", "M8 12l-4 4 4 4"],
        }
    }
}

impl Icon {
    /// What its paths are drawn in: the ticks are wider than tall.
    fn view_box(self) -> &'static str {
        match self {
            Self::Sent | Self::Read => "0 0 18 12",
            Self::Downloaded => "0 0 23 12",
            _ => "0 0 24 24",
        }
    }
}

/// The icon `icon`, for a button that names it in its `title` and `aria-label`.
pub fn icon(icon: Icon) -> impl IntoView {
    view! {
        <svg class="glyph" viewBox=icon.view_box() aria-hidden="true">
            {icon.paths().iter().map(|path| view! { <path d=*path /> }).collect_view()}
        </svg>
    }
}
