//! Voice Controls with its router row, and the UPnP Journal beside it.
//! `captures/rust24/`.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_upnp
//! ```
//!
//! Headless: no window, no event loop, no display server, and **no router**.
//! A stub gateway on loopback answers SSDP and then HTTP, exactly as the one in
//! `tests/upnp_window.rs` does, and the client is driven at it through real
//! clicks — so the journal in the picture is a real search with real timings,
//! not a window filled in by hand.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::upnp::Search;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::widgets::{find, MouseButton};
use kdx_ui::{Event, Point, Rect, WidgetId};

const VWIN: WidgetId = ids::VOICE_WIN;
const V_JOURNAL: WidgetId = VWIN + 0x16;

const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL>
</service></serviceList></device></root>"#;

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust24")
        .join(format!("{name}.png"))
}

/// The stub gateway: SSDP, a description, and a router that says yes.
fn gateway() -> SocketAddr {
    let http = TcpListener::bind(("127.0.0.1", 0)).expect("bind http");
    let http_port = http.local_addr().unwrap().port();
    let ssdp = UdpSocket::bind(("127.0.0.1", 0)).expect("bind ssdp");
    let addr = ssdp.local_addr().unwrap();

    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, who)) = ssdp.recv_from(&mut buf) {
            if String::from_utf8_lossy(&buf[..n]).starts_with("M-SEARCH") {
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{http_port}/rootDesc.xml\r\n\r\n"
                );
                let _ = ssdp.send_to(reply.as_bytes(), who);
            }
        }
    });
    std::thread::spawn(move || {
        for stream in http.incoming().flatten() {
            std::thread::spawn(move || serve(stream));
        }
    });
    addr
}

fn serve(mut sock: std::net::TcpStream) {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let Ok(n) = sock.read(&mut buf) else { return };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let want: usize = kdx_net::upnp::header(head, "Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if body.len() >= want {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let head = text.split_once("\r\n\r\n").map(|(h, _)| h).unwrap_or(&text);
    let body = if head.starts_with("GET") {
        DESC.to_string()
    } else if kdx_net::upnp::header(head, "SOAPACTION")
        .unwrap_or_default()
        .contains("GetExternalIPAddress")
    {
        "<?xml version=\"1.0\"?><s:Envelope><s:Body><u:GetExternalIPAddressResponse>\
         <NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>\
         </u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
            .to_string()
    } else {
        "<?xml version=\"1.0\"?><s:Envelope><s:Body><u:AddPortMappingResponse/>\
         </s:Body></s:Envelope>"
            .to_string()
    };
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(reply.as_bytes());
}

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = rect_of(ui, win, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn main() {
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());
    let scratch = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-upnp");
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    kdx_gui::store::set_root(Some(scratch));
    std::env::set_var("KDX_NO_AUDIO", "1");

    let gw = gateway();
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    let mut c = Client::new_headless(&mut ui, Args::default());
    c.set_upnp_search(Search::At(gw));
    c.open_voice_for_test(&mut ui);

    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        c.on_frame(&mut ui, &[]);
        if c.router_for_test().mapped_port().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    c.on_frame(&mut ui, &[]);
    ui.render_sheet(Some(&out("gui-voice-upnp")));

    click(&mut c, &mut ui, VWIN, V_JOURNAL);
    c.on_frame(&mut ui, &[]);
    ui.render_sheet(Some(&out("gui-upnp-journal")));

    println!(
        "mapped {:?}, {} journal lines",
        c.router_for_test().mapped_port(),
        c.router_for_test().lines().len()
    );
    for line in c.router_for_test().lines() {
        println!("  {line}");
    }
    for n in ["gui-voice-upnp", "gui-upnp-journal"] {
        if out(n).exists() {
            println!("wrote {}", out(n).display());
        }
    }
}
