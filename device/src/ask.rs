//! What other boards ask with BOOT is a question on the screen here: what a
//! computer wants, and which computer.

use alloc::string::String;
use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant, Timer};
use espcrypt_touch::board::{Answer, Ask, From, Question};

struct Open {
    question: Question,
    until: Instant,
    answer: Option<Answer>,
}

struct Asked {
    /// Of the question that was asked last.
    last: u32,
    open: Option<Open>,
}

static ASKED: Mutex<CriticalSectionRawMutex, RefCell<Asked>> =
    Mutex::new(RefCell::new(Asked { last: 0, open: None }));

fn asked<R>(change: impl FnOnce(&mut Asked) -> R) -> R {
    ASKED.lock(|asked| change(&mut asked.borrow_mut()))
}

/// The question goes away with this, also when the computer that asked is
/// gone before there is an answer.
struct OnScreen;

impl Drop for OnScreen {
    fn drop(&mut self) {
        let _gone = asked(|asked| asked.open.take());
    }
}

/// Who wants something, and what. It stands where other boards have a button.
pub struct Boot {
    pub ask: Ask,
    pub from: From,
    pub about: String,
    /// Somebody did it on the board itself: that is no question.
    pub here: bool,
}

impl Boot {
    pub fn new() -> Boot {
        Boot { ask: Ask::Action, from: From::Cable, about: String::new(), here: false }
    }

    /// Whether somebody allows it.
    pub async fn allowed(&self, seconds: u64) -> bool {
        self.here || matches!(self.answered(seconds).await, Answer::Yes | Answer::Longer)
    }

    pub async fn answered(&self, seconds: u64) -> Answer {
        let until = Instant::now() + Duration::from_secs(seconds);
        let (from, about) = (self.from.clone(), self.about.clone());
        let _shown = OnScreen;
        asked(|asked| {
            asked.last = asked.last.wrapping_add(1);
            let question = Question { id: asked.last, ask: self.ask, from, about, left: seconds as u16 };
            asked.open = Some(Open { question, until, answer: None });
        });
        while Instant::now() < until {
            if let Some(answer) = asked(|asked| asked.open.as_ref().and_then(|open| open.answer)) {
                return answer;
            }
            Timer::after_millis(30).await;
        }
        Answer::No
    }
}

/// What is on the screen now.
pub fn question() -> Option<Question> {
    let open = asked(|asked| {
        let open = asked.open.as_ref().filter(|open| open.answer.is_none())?;
        Some((open.question.clone(), open.until))
    });
    open.map(|(question, until)| {
        let left = until.saturating_duration_since(Instant::now()).as_millis().div_ceil(1000) as u16;
        Question { left, ..question }
    })
}

pub fn answer(id: u32, answer: Answer) {
    asked(|asked| {
        if let Some(open) = asked.open.as_mut().filter(|open| open.question.id == id) {
            open.answer = Some(answer);
        }
    });
}
