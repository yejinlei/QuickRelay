import io

p = 'crates/quickrelay-transport/src/worker.rs'
s = io.open(p, encoding='utf-8').read()


def repl_between(start_marker, end_marker, new):
    global s
    i = s.index(start_marker)
    j = s.index(end_marker, i)
    s = s[:i] + new + s[j:]


def R(a, b):
    global s
    assert a in s, repr(a[:60])
    s = s.replace(a, b, 1)


R("use std::io::{Read, Write};", "use std::io::{Read, Write};\nuse std::sync::Arc;")
R("use mio::{Interest, Poll, Token};", "use mio::{Interest, Poll, Token, Waker};")

new_wake = (
    "/// A drop in the bucket that lets another thread end this worker's loop.\n"
    "///\n"
    "/// The control plane holds one of these and the worker keeps its own clone,\n"
    "/// both waking the same kernel object. Sharing the waker is what lets a wake\n"
    "/// that arrives *before* `run` starts still break the very first poll: a\n"
    "/// control-byte socket would only fire once that socket is registered, and\n"
    "/// the registration happens inside `run`. `wake` takes `&self` for the same\n"
    "/// reason - the control thread must not borrow the waker just to end the run.\n"
    "pub struct WorkerWake {\n"
    "    handle: Arc<Waker>,\n"
    "}\n"
    "\n"
    "impl WorkerWake {\n"
    "    /// Ask the worker to end its loop.\n"
    "    pub fn wake(&self) {\n"
    "        let _ = self.handle.wake();\n"
    "    }\n"
    "}\n"
    "\n"
)
repl_between(
    "/// A drop in the bucket that lets another thread end this worker's loop.",
    "/// What the loop did before it stopped.",
    new_wake,
)

R("    conns: ConnMgr,\n    wake_in: Option<TcpStream>,", "    conns: ConnMgr,\n    waker: Arc<Waker>,")

R(
    "        let poll = Poll::new()?;\n"
    "        let (mut in_end, out_end) = crate::connmgr::wake_pair()?;\n"
    "        poll.registry().register(&mut in_end, Token(EVENT_WAKE as usize), Interest::READABLE)?;\n"
    "        let wake = WorkerWake { handle: out_end };\n"
    "        Ok((\n"
    "            Worker {\n"
    "                config,\n"
    "                poll,\n"
    "                handler,\n"
    "                udp: None,\n"
    "                listener: None,\n"
    "                conns: ConnMgr::new(),\n"
    "                wake_in: Some(in_end),\n"
    "                stats: WorkerStats::default(),\n"
    "            },\n"
    "            wake,\n"
    "        ))",
    "        let poll = Poll::new()?;\n"
    "        let waker = Arc::new(Waker::new(poll.registry(), Token(EVENT_WAKE as usize))?);\n"
    "        Ok((\n"
    "            Worker {\n"
    "                config,\n"
    "                poll,\n"
    "                handler,\n"
    "                udp: None,\n"
    "                listener: None,\n"
    "                conns: ConnMgr::new(),\n"
    "                waker,\n"
    "                stats: WorkerStats::default(),\n"
    "            },\n"
    "            WorkerWake { handle: waker.clone() },\n"
    "        ))",
)

repl_between(
    "    /// Consume the wake byte so the poll arm does not stay ready.",
    "    /// The soonest time a connection will be reclaimed.",
    "    /// Drop the wake event so the poll does not report it twice.\n"
    "    fn drain_wake(&mut self) {\n"
    "        let _ = self.waker.wake();\n"
    "    }\n"
    "\n",
)

R(
    "            self.drain_replies();\n"
    "            self.stats.ticks += 1;",
    "            self.drain_replies();\n"
    "            // Re-arm before the next poll: mio wakes are level-triggered, so\n"
    "            // a wake that lands while every interest is still registered would\n"
    "            // otherwise be swallowed by the kernel and the loop would sit in\n"
    "            // `poll` until its deadline expired.\n"
    "            let _ = self.waker.wake();\n"
    "            self.stats.ticks += 1;",
)

io.open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('ok')
