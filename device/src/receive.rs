//! ML-KEM needs about 40 KB of stack, and a command that came in over Wi-Fi
//! already stands on 55 KB. So the keys to receive files with are made in a
//! task of their own, which starts on a stack that is nearly empty.

use alloc::vec::Vec;
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, signal::Signal};
use espcrypt_protocol::send::{ID_BYTES, file_key, public_key};
use zeroize::Zeroizing;

struct Ask {
    secret: Zeroizing<[u8; 32]>,
    id: [u8; ID_BYTES],
    sender: Option<Vec<u8>>,
}

static ASKED: Signal<CriticalSectionRawMutex, Ask> = Signal::new();
static ANSWER: Signal<CriticalSectionRawMutex, Option<Zeroizing<Vec<u8>>>> = Signal::new();

/// Without a sender: the public key for this id. With what a sender put in a
/// file: the key of that file. The commands of the board run one at a time, so
/// there is never a second one that asks.
pub async fn ask(secret: Zeroizing<[u8; 32]>, id: [u8; ID_BYTES], sender: Option<Vec<u8>>) -> Option<Zeroizing<Vec<u8>>> {
    // What is left of somebody who stopped waiting.
    ANSWER.reset();
    ASKED.signal(Ask { secret, id, sender });
    ANSWER.wait().await
}

#[embassy_executor::task]
pub async fn task() {
    loop {
        let ask = ASKED.wait().await;
        ANSWER.signal(match &ask.sender {
            None => Some(Zeroizing::new(public_key(&ask.secret, &ask.id))),
            Some(sender) => file_key(&ask.secret, &ask.id, sender).map(|key| {
                let key = Zeroizing::new(key);
                Zeroizing::new(key.to_vec())
            }),
        });
    }
}
