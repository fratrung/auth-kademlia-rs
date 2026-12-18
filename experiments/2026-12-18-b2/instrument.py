"""Instrument a disposable source archive, never the main checkout."""
from pathlib import Path
import shutil
import sys

src = Path(sys.argv[1]).resolve() / "src"
if src == Path(__file__).resolve().parents[2] / "src":
    raise ValueError("use a disposable tree")


def replace(file, old, new):
    path = src / (file + ".rs")
    code = path.read_text()
    if old not in code:
        raise ValueError((path, old))
    path.write_text(code.replace(old, new, 1))


shutil.copy(Path(__file__).with_name("b2.rs"), src/"protocol/b2.rs")
replace("protocol/mod", "mod client;", "mod client;\n#[cfg(test)] pub(crate) mod b2;")
replace("network/mod", "let reached = !nodes.is_empty();", """
                crate::protocol::b2::phase("own");
                let reached = !nodes.is_empty();""")
replace("network/mod", "if !ok || id_bytes.len() != ID_LEN {", """
        if !ok { crate::protocol::b2::event(Some(addr.1), "ping_miss"); }
        if !ok || id_bytes.len() != ID_LEN {""")
replace("network/maintenance", "let far = proto.join_refresh_ids().await;", """
    crate::protocol::b2::phase("refresh");
    let far = proto.join_refresh_ids().await;""")
replace("protocol/contacts", ".map(|bucket| random_id_in(&bucket.range))",
        ".map(crate::protocol::b2::refresh)")
replace("protocol/client", "let Some(sock_addr) = peer.socket_addr() else {\n            return RawResponse(false, FindPayload::Empty);\n        };\n        match self", """
        super::b2::event(peer.port,"find");
        let Some(sock_addr) = peer.socket_addr() else {
            return RawResponse(false, FindPayload::Empty);
        };
        match self""")
replace("protocol/client", 'log::warn!("no response from {}", peer);\n                self.note_failure(&peer).await;', """
                self.note_failure(&peer).await;
                let table = self.router.read().await;
                super::b2::event(peer.port, if table.has_failures(&peer.id) {
                    "backoff"
                } else if table.get_contact(&peer.id).is_none() {
                    "unregistered"
                } else { "other" });""")
replace("crawling/reported", "match held.get(&node) {", """
            crate::protocol::b2::event(node.port, match held.get(&node) {
                Some(Held::Failing) => "skip_backoff",
                Some(Held::Live) => "live",
                None if self.failed.contains(&node) => "skip_failed",
                None if self.is_new(&node) => "new",
                None => "seen",
            });
            match held.get(&node) {""")
replace("crawling/reported", "self.failed.extend(peers);", """
        for p in &peers { crate::protocol::b2::event(p.port, "lookup_failed"); }
        self.failed.extend(peers);""")
replace("protocol/transport", 'log::debug!("RPC timeout for msg_id={}", msg_id);',
        'super::b2::event(Some(addr.port()),request.kind);')
