use std::rc::Rc;

use kastron::KastronApp;

#[kastron::get("/non-send", access = "public")]
async fn non_send_handler() -> String {
    let local_only = Rc::new(String::from("not-send"));
    tokio::task::yield_now().await;
    (*local_only).clone()
}

fn main() {
    let _ = KastronApp::builder().route_entry(non_send_handler_route());
}
