use crate::bridge::GuiCmd::SendMsg;
use helpers::messageSIR_DESIR::Messages::GuiMsg;
use helpers::messageSIR_DESIR::{deserialize_message, serialize_message, ChangeDetailsReqMessage, ConnectToMessage, DeleteCircuitMessage, GetHiddenServicesMessage, GuiMsgMessage, LoginReqMassage, Messages, SignupReqMassage};
/// bridge.rs
///
/// Connects to the Client process on 127.0.0.1:40000.
/// Sends `GuiCmd` values (serialised with helpers::messageSIR_DESIR::serialize_message)
/// and returns `GuiEvent` values decoded from the same wire format.
///
/// The Client already handles the GUI connection in `handle_gui`.
/// We mirror what `handle_gui` expects: a stream of Messages frames,
/// and it pushes back Messages frames in response.

use std::io;
use tokio::{
	io::{AsyncReadExt, AsyncWriteExt},
	net::TcpStream,
	sync::mpsc,
};

pub const CLIENT_ADDR: &str = "127.0.0.1:40000";

// ── Commands GUI → Client (thin wrapper so app.rs stays clean) ───────────────

#[derive(Debug, Clone)]
pub enum GuiCmd {
    Login    { username: String, password: String },
    Signup   { username: String, password: String, confirm: String },
    GetServices,
    ConnectTo { service_index: usize },
    SendMsg  { circuit_id: usize, text: String },
	DeleteConv {circuit_id: usize},
    ChangeDetails { username: String, password: String, token: String },
    Disconnect,
}

// ── Events Client → GUI ──────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum GuiEvent {
    Connected,
    ConnectionFailed(String),
    LoginOk  { username: String, token: String },
    LoginDeny { reason: String },
    SignupOk  { username: String, token: String },
    SignupDeny { reason: String },
    ServicesList(Vec<ServiceInfo>),
	DeleteOk { circuit_id: usize },
    ConnectOk  { circuit_id: usize, peer: String },
    ConnectFail(String),
    MsgReceived { circuit_id: usize, sender: String, text: String },
    ChangeOk,
    ChangeDeny(String),
    ClientError(String),
    /// Internal: no event (used by the Tick polling loop)
    None,
    /// Internal: batch of events drained in one tick
    Batch(Vec<GuiEvent>),
}

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub index:    usize,
    pub username: String,
    pub address:  String,
}

// ── Spawn the bridge ─────────────────────────────────────────────────────────

pub fn spawn(
) -> (mpsc::UnboundedSender<GuiCmd>, mpsc::UnboundedReceiver<GuiEvent>) {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| CLIENT_ADDR.into());

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<GuiCmd>();
    let (evt_tx, evt_rx)     = mpsc::unbounded_channel::<GuiEvent>();

    tokio::spawn(async move {
        // ── Connect ──────────────────────────────────────────────────────────
        let stream = loop {
	        match TcpStream::connect(&addr).await {
	            Ok(s)  => { let _ = evt_tx.send(GuiEvent::Connected); break s; }
	            Err(e) => { let _ = evt_tx.send(GuiEvent::ConnectionFailed(e.to_string())); }
	        }
        };

        let (mut reader, mut writer) = stream.into_split();

        // ── Writer task ───────────────────────────────────────────────────────
        let evt_tx2 = evt_tx.clone();
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                let msg = cmd_to_message(cmd);
                if let Some(msg) = msg {
                    let bytes = serialize_message(&msg);
	                println!("Sending message to logic {:?}", bytes);
                    if writer.write_all(&bytes).await.is_err() {
	                    println!("Failed to send message");
	                    break;
                    }
                }
            }
            drop(evt_tx2);
        });

        // ── Reader loop ───────────────────────────────────────────────────────
        loop {
            match read_frame(&mut reader).await {
                Ok(bytes) => {
                    let msg = deserialize_message(bytes);
	                println!("Received message from logic {:?}", msg);
                    if let Some(evt) = message_to_event(msg) {
	                    println!("event {:?}", evt);
                        if evt_tx.send(evt).is_err() {
	                        println!("Failed to send event");
	                        break;
                        }
                    }
                }
                Err(_) => {
                    let _ = evt_tx.send(GuiEvent::ClientError(
                        "Lost connection to client.".into()
                    ));
	                println!("Lost connection to logic");
                    break;
                }
            }
        }
    });

    (cmd_tx, evt_rx)
}

// ── Read one length-prefixed frame ────────────────────────────────────────────

async fn read_frame(reader: &mut tokio::net::tcp::OwnedReadHalf) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 8];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::from_be_bytes(len_buf);
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

// ── GuiCmd → Messages ─────────────────────────────────────────────────────────

fn cmd_to_message(cmd: GuiCmd) -> Option<Messages> {
    match cmd {
        GuiCmd::Login { username, password } =>
            Some(Messages::LoginReq(LoginReqMassage { username, password })),

        GuiCmd::Signup { username, password, confirm } =>
            Some(Messages::SignupReq(SignupReqMassage {
                username,
                password,
                password_confirmation: confirm,
            })),

        GuiCmd::ChangeDetails { username, password, token } =>
            Some(Messages::ChangeDetailsReq(ChangeDetailsReqMessage {
                token,
                new_username: username,
                new_password: password,
            })),

        GuiCmd::GetServices =>
            Some(Messages::GetHiddenServices(GetHiddenServicesMessage {
                token: String::new(),
            })),
	    
	    GuiCmd::DeleteConv {circuit_id} => Some(Messages::DeleteCircuit(DeleteCircuitMessage::new(circuit_id))),
	    
	    GuiCmd::ConnectTo { service_index} =>
	        Some(Messages::ConnectTo(ConnectToMessage {
		        serv_idx: service_index
	        })),
	    
	    SendMsg {circuit_id, text} =>
	    Some(GuiMsg(GuiMsgMessage::new(
		    text,
		    circuit_id,
		    String::new()
		    ))), //client logic doesnt need the username

        _ => None,
    }
}

// ── Messages → GuiEvent ───────────────────────────────────────────────────────

fn message_to_event(msg: Messages) -> Option<GuiEvent> {
    match msg {
        Messages::LoginOk(m) =>
            Some(GuiEvent::LoginOk {
                username: String::new(), // filled in by app state
                token: m.token,
            }),

        Messages::LoginDeny(m) =>
            Some(GuiEvent::LoginDeny { reason: m.error }),

        Messages::SignupDeny(m) =>
            Some(GuiEvent::SignupDeny { reason: m.error }),

        // LoginOk is also the signup success response
        // (client returns LoginOk after signup)

        Messages::ChangeDetailsOk(_) =>
            Some(GuiEvent::ChangeOk),

        Messages::ChangeDetailsDeny(m) =>
            Some(GuiEvent::ChangeDeny(m.error)),

        Messages::HiddenServicesList(m) => {
            let services = m.services
                .into_iter()
                .enumerate()
                .map(|(i, s)| ServiceInfo {
                    index: i,
                    username: s.username,
                    address:  s.address,
                })
                .collect();
            Some(GuiEvent::ServicesList(services))
        }
	    
	    Messages::DeleteCircuit(m) => {
		    Some(GuiEvent::DeleteOk {circuit_id: m.circ_id})
	    }
	    
	    Messages::Connected(m) => {
		    Some(GuiEvent::ConnectOk {
			    circuit_id:m.circ_id, peer:m.username
		    })
	    }

        GuiMsg(m) => {
            Some(GuiEvent::MsgReceived {
                circuit_id: m.circ_id,
                sender: m.username,
                text: m.message,
            })
        }

        Messages::NotAMessage => None,
        _ => None,
    }
}