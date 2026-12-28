//! The prompt window on Wayland: a surface on the overlay layer, in the bottom
//! right corner of the screen in use, drawn by iced's software renderer.
//!
//! winit, which iced's windows come from, has no layer surfaces, so this is
//! the little of a window toolkit the card needs: one surface, a pointer and a
//! finger. It never asks for the keyboard. What the card holds and does is in
//! [`crate::prompt_window`], which its tests drive without a display. Here
//! only the loop, [`serve`], and the choice of a seat have tests.
//!
//! The surface is as tall as the tallest card, with the card at its bottom.
//! Places on a surface count from its top, and a pointer at rest is not told
//! that they changed: on a surface that grew with its card, the next click
//! landed on another button than the one under the pointer.

use futures::FutureExt as _;
use iced::{mouse, Event, Point, Size};
use smithay_client_toolkit as sctk;
use std::time::Instant;

use sctk::activation::{ActivationHandler, ActivationState, RequestData};
use sctk::compositor::{CompositorHandler, CompositorState, Region};
use sctk::output::{OutputHandler, OutputState};
use sctk::reexports::client::backend::WaylandError;
use sctk::reexports::client::globals::{registry_queue_init, GlobalList};
use sctk::reexports::client::protocol::{
    wl_output, wl_pointer, wl_seat, wl_shm, wl_surface, wl_touch,
};
use sctk::reexports::client::{Connection, EventQueue, Proxy as _, QueueHandle};
use sctk::registry::{ProvidesRegistryState, RegistryState};
use sctk::seat::pointer::{
    CursorIcon, PointerEvent, PointerEventKind, PointerHandler, ThemeSpec, ThemedPointer, BTN_LEFT,
};
use sctk::seat::touch::TouchHandler;
use sctk::seat::{Capability, SeatHandler, SeatState};
use sctk::shell::wlr_layer::{
    Anchor, KeyboardInteractivity, Layer, LayerShell, LayerShellHandler, LayerSurface,
    LayerSurfaceConfigure,
};
use sctk::shell::WaylandSurface as _;
use sctk::shm::{slot::SlotPool, Shm, ShmHandler};

use crate::prompt_window::{
    gone, with_shadow, Engine, Failure, Message, Painter, PromptWindow, Sight, MARGIN,
};
use crate::views::prompt_window::RADIUS;

type Error = Box<dyn std::error::Error>;

struct Shell {
    registry: RegistryState,
    seats: SeatState,
    outputs: OutputState,
    compositor: CompositorState,
    layers: LayerShell,
    shm: Shm,
    /// `None` with a compositor that gives no tokens.
    activation: Option<ActivationState>,
    /// The seat of the last press or release, and its number.
    click: Option<(wl_seat::WlSeat, u32)>,
    token: Option<String>,
    pool: SlotPool,
    painter: Painter,
    /// The pointer of the first seat that has one, and that seat.
    pointer: Option<(wl_seat::WlSeat, ThemedPointer)>,
    /// The same for fingers.
    touch: Option<(wl_seat::WlSeat, wl_touch::WlTouch)>,
    /// The finger that answers; others are ignored while it is down.
    finger: Option<i32>,
    /// `None` while there is nothing to show.
    surface: Option<LayerSurface>,
    size: Size,
    /// The height the surface has room for. It has [`MARGIN`] more on every
    /// side.
    tallest: f32,
    scale: i32,
    /// The compositor accepted the surface: it may be drawn.
    configured: bool,
    sight: Sight,
    /// What the pointer did and where, since the last turn (see
    /// [`Painter::cursor`]).
    events: Vec<(Event, mouse::Cursor)>,
    /// The surface came up or changed screens.
    moved: bool,
    /// Something may look different, or be of another size.
    redraw: bool,
    /// The compositor took the surface away.
    closed: bool,
}

/// Runs `window` until it is over.
pub fn run(mut window: PromptWindow, first: iced::Task<Message>) -> Result<(), Failure> {
    let setup = || -> Result<_, Error> {
        let conn = Connection::connect_to_env()?;
        let (globals, queue) = registry_queue_init::<Shell>(&conn)?;
        let qh = queue.handle();
        let shell = Shell::new(&globals, &qh)?;
        Ok((conn, queue, shell))
    };
    let (conn, queue, mut shell) = setup().map_err(|e| Failure::CannotShow(e.to_string()))?;
    let qh = queue.handle();
    window.has_tokens = shell.activation.is_some();
    serve(
        &conn,
        queue,
        window,
        first,
        |queue, window, engine, news| {
            queue.dispatch_pending(&mut shell)?;
            shell.redraw |= news;
            shell.turn(&conn, &qh, window, engine)
        },
    )
    .map_err(|e| Failure::Lost(e.to_string()))
}

/// Calls `turn` whenever the compositor may have said something, or, with
/// `true`, a message changed `window`, until that is over.
fn serve<S>(
    conn: &Connection,
    mut queue: EventQueue<S>,
    mut window: PromptWindow,
    first: iced::Task<Message>,
    mut turn: impl FnMut(&mut EventQueue<S>, &mut PromptWindow, &mut Engine, bool) -> Result<(), Error>,
) -> Result<(), Error> {
    // Not made inside the loop: tokio panics when a runtime goes while another
    // one runs on the same thread.
    let mut engine = Engine::new()?;
    let looping = async {
        engine.spawn(first);
        engine.follow(&window);
        let socket = conn.backend().poll_fd().try_clone_to_owned()?;
        // SAFETY: an open descriptor of its own, which it closes itself.
        let socket = unsafe { tokio::io::unix::AsyncFd::register(socket) }?;
        let mut news = false;
        while !window.is_over() {
            turn(&mut queue, &mut window, &mut engine, news)?;
            news = false;
            match conn.flush() {
                Err(e) if !would_block(&e) => return Err(e.into()),
                _ => {}
            }
            // tokio looks at the socket only while this waits, which it would
            // never do with a message after every frame: no click would come.
            tokio::task::yield_now().await;
            // `None`: more was read meanwhile.
            let Some(reading) = queue.prepare_read() else {
                continue;
            };
            tokio::select! {
                ready = socket.readable() => {
                    let mut ready = ready?;
                    match reading.read() {
                        // With libwayland this too means that there was
                        // nothing to read. Without it the socket would count
                        // as ready for ever, and the loop never wait.
                        Ok(0) => ready.clear_ready(),
                        Ok(_) => {}
                        Err(e) if would_block(&e) => ready.clear_ready(),
                        Err(e) => return Err(e.into()),
                    }
                }
                message = engine.next() => {
                    drop(reading);
                    // With all that wait: a frame takes 14 ms at 2x, and 128
                    // prompts may come at once.
                    let mut next = Some(message);
                    while let Some(message) = next {
                        engine.update(&mut window, message);
                        next = engine.next().now_or_never();
                    }
                    news = true;
                }
            }
        }
        Ok(())
    };
    let clock = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    clock.block_on(looping)
}

fn would_block(error: &WaylandError) -> bool {
    matches!(error, WaylandError::Io(io) if io.kind() == std::io::ErrorKind::WouldBlock)
}

impl Shell {
    fn new(globals: &GlobalList, qh: &QueueHandle<Self>) -> Result<Self, Error> {
        let shm = Shm::bind(globals, qh)?;
        let mut painter = Painter::new().ok_or("no software renderer")?;
        Ok(Self {
            registry: RegistryState::new(globals),
            seats: SeatState::new(globals, qh),
            outputs: OutputState::new(globals, qh),
            compositor: CompositorState::bind(globals, qh)?,
            layers: LayerShell::bind(globals, qh)?,
            activation: ActivationState::bind(globals, qh).ok(),
            click: None,
            token: None,
            pool: SlotPool::new(4096, &shm)?,
            shm,
            tallest: painter.tallest(),
            painter,
            pointer: None,
            touch: None,
            finger: None,
            surface: None,
            size: Size::ZERO,
            scale: 1,
            configured: false,
            sight: Sight::default(),
            events: Vec::new(),
            moved: false,
            redraw: false,
            closed: false,
        })
    }

    /// Hands what happened to the card, and draws it when it changed.
    fn turn(
        &mut self,
        conn: &Connection,
        qh: &QueueHandle<Self>,
        window: &mut PromptWindow,
        engine: &mut Engine,
    ) -> Result<(), Error> {
        if self.closed {
            return Err("the compositor closed the surface".into());
        }
        if let Some(token) = self.token.take() {
            window.open_app(Some(token));
        }
        if self.redraw {
            self.follow(qh, window)?;
        }
        if self.surface.is_none() || !self.configured {
            return Ok(());
        }
        if std::mem::take(&mut self.moved) {
            window.moved();
            self.redraw = true;
        }
        if !self.events.is_empty() {
            let events = std::mem::take(&mut self.events);
            let (messages, changed, shape) = self.painter.handle(window, self.size, events);
            self.redraw |= changed || !messages.is_empty();
            if let Some((_, pointer)) = &self.pointer {
                let icon = match shape {
                    mouse::Interaction::Pointer => CursorIcon::Pointer,
                    _ => CursorIcon::Default,
                };
                let _ = pointer.set_cursor(conn, icon);
            }
            for message in messages {
                engine.update(window, message);
            }
            if window.asks_for_token() {
                self.ask_for_token(qh);
            }
            // The answer may have been the last one.
            self.follow(qh, window)?;
        }
        if self.surface.is_some() && std::mem::take(&mut self.redraw) {
            self.draw(qh, window)?;
            window.drawn();
        }
        Ok(())
    }

    /// Opens or closes the surface, or makes room on it for another card.
    fn follow(&mut self, qh: &QueueHandle<Self>, window: &PromptWindow) -> Result<(), Error> {
        let Some(size) = self.painter.size(window) else {
            self.surface = None;
            self.configured = false;
            self.finger = None;
            self.painter.cursor = mouse::Cursor::Unavailable;
            self.events.clear();
            self.redraw = false;
            return Ok(());
        };
        if self.surface.is_some() && size == self.size {
            return Ok(());
        }
        if size.height > self.tallest {
            // A notification can still ask.
            return Err("a card taller than its surface".into());
        }
        self.size = size;
        self.redraw = true;
        let margin = MARGIN as i32;
        let (width, height) = (size.width as i32, size.height as i32);
        let surface = self.surface.get_or_insert_with(|| {
            self.scale = 1;
            self.sight = Sight::default();
            // No screen named: the compositor takes the one in use.
            let layer = self.layers.create_layer_surface(
                qh,
                self.compositor.create_surface(qh),
                Layer::Overlay,
                Some("colony-firewall-prompt"),
                None,
            );
            layer.set_anchor(Anchor::BOTTOM | Anchor::RIGHT);
            layer.set_keyboard_interactivity(KeyboardInteractivity::None);
            let height = self.tallest as i32;
            layer.set_size((width + 2 * margin) as u32, (height + 2 * margin) as u32);
            layer
        });
        // A click beside the card goes to what is under the surface.
        let card = Region::new(&self.compositor)?;
        let above = self.tallest as i32 - height;
        card.add(margin, margin + above, width, height);
        surface.set_input_region(Some(card.wl_region()));
        if !self.configured {
            // The compositor answers before anything may be drawn. Another
            // card's region goes with the frame that shows it.
            surface.commit();
        }
        Ok(())
    }

    fn draw(&mut self, qh: &QueueHandle<Self>, window: &PromptWindow) -> Result<(), Error> {
        let surface = self.surface.as_ref().ok_or("no surface")?;
        let scale = self.scale.max(1);
        // A compositor too old to be told gets, and shows, one pixel for one.
        let told = surface.set_buffer_scale(scale as u32).is_ok();
        let scale = if told { scale } else { 1 };
        let card = self.painter.draw(window, self.size, scale as u32);
        let pixels = Size::new(
            self.size.width as u32 * scale as u32,
            self.size.height as u32 * scale as u32,
        );
        let margin = MARGIN as u32 * scale as u32;
        let rgba = with_shadow(&card, pixels, margin, RADIUS * scale as f32);
        let above = (self.tallest - self.size.height) as i32 * scale;
        let (width, height) = (
            (pixels.width + 2 * margin) as i32,
            (pixels.height + 2 * margin) as i32 + above,
        );
        let format = wl_shm::Format::Argb8888;
        let (buffer, canvas) = self.pool.create_buffer(width, height, width * 4, format)?;
        let (empty, canvas) = canvas.split_at_mut((above * width * 4) as usize);
        empty.fill(0);
        // That format is little-endian: blue first.
        let (to, from) = (canvas.as_chunks_mut().0, rgba.as_chunks().0);
        for (to, [red, green, blue, alpha]) in to.iter_mut().zip(from) {
            *to = [*blue, *green, *red, *alpha];
        }
        buffer.attach_to(surface.wl_surface())?;
        surface.wl_surface().damage(0, 0, i32::MAX, i32::MAX);
        if self.sight.drawn(Instant::now()) {
            let about = surface.wl_surface().clone();
            surface.wl_surface().frame(qh, about);
        }
        surface.commit();
        Ok(())
    }

    /// Listens to a pointer and to a finger, where a seat other than `gone`
    /// has one.
    fn follow_seats(&mut self, qh: &QueueHandle<Self>, gone: Option<&wl_seat::WlSeat>) {
        for seat in self.seats.seats().filter(|seat| Some(seat) != gone) {
            let Some(has) = self.seats.info(&seat) else {
                continue;
            };
            if has.has_pointer && self.pointer.is_none() {
                let surface = self.compositor.create_surface(qh);
                let shm = self.shm.wl_shm().clone();
                let theme = ThemeSpec::default();
                let pointer = self
                    .seats
                    .get_pointer_with_theme(qh, &seat, &shm, surface, theme);
                self.pointer = pointer.ok().map(|pointer| (seat.clone(), pointer));
            }
            if has.has_touch && self.touch.is_none() {
                let touch = self.seats.get_touch(qh, &seat);
                self.touch = touch.ok().map(|touch| (seat, touch));
            }
        }
    }

    /// The pointer of `seat` is gone. If it was ours, nothing is pressed.
    fn drop_pointer(&mut self, seat: &wl_seat::WlSeat) {
        if self.pointer.take_if(|(of, _)| of == seat).is_some() {
            self.events.extend(gone());
        }
    }

    fn drop_touch(&mut self, seat: &wl_seat::WlSeat) {
        if let Some((_, touch)) = self.touch.take_if(|(of, _)| of == seat) {
            if touch.version() >= 3 {
                touch.release();
            }
            self.finger = None;
            self.events.extend(gone());
        }
    }

    /// For the click on "Details". The answer is [`Self::token`].
    fn ask_for_token(&self, qh: &QueueHandle<Self>) {
        if let Some(activation) = &self.activation {
            let about = RequestData {
                app_id: Some("colony-firewall".into()),
                seat_and_serial: self.click.clone(),
                surface: self.surface.as_ref().map(|s| s.wl_surface().clone()),
            };
            activation.request_token(qh, about);
        }
    }

    fn is_ours(&self, surface: &wl_surface::WlSurface) -> bool {
        self.surface
            .as_ref()
            .is_some_and(|ours| ours.wl_surface() == surface)
    }

    /// Notes `event`, or a move, at a place on the surface. Returns the place
    /// as [`Painter::cursor`] has it.
    fn pointer_at(&mut self, (x, y): (f64, f64), event: Option<mouse::Event>) -> Point {
        let position = Point::new(x as f32 - MARGIN, y as f32 - MARGIN - self.tallest);
        let event = event.unwrap_or(mouse::Event::CursorMoved { position });
        self.events
            .push((Event::Mouse(event), mouse::Cursor::Available(position)));
        position
    }
}

impl LayerShellHandler for Shell {
    fn closed(&mut self, _: &Connection, _: &QueueHandle<Self>, layer: &LayerSurface) {
        self.closed |= self.surface.as_ref() == Some(layer);
    }

    fn configure(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        layer: &LayerSurface,
        _: LayerSurfaceConfigure,
        _: u32,
    ) {
        if self.surface.as_ref() == Some(layer) {
            self.moved |= !self.configured;
            self.configured = true;
            self.redraw = true;
        }
    }
}

impl ActivationHandler for Shell {
    type RequestData = RequestData;

    fn new_token(&mut self, token: String, _: &RequestData) {
        self.token = Some(token);
    }
}

impl PointerHandler for Shell {
    fn pointer_frame(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_pointer::WlPointer,
        events: &[PointerEvent],
    ) {
        use mouse::{Button::Left, Event as Mouse};
        for event in events {
            if !self.is_ours(&event.surface) {
                continue;
            }
            if let PointerEventKind::Press { serial, .. }
            | PointerEventKind::Release { serial, .. } = event.kind
            {
                let seat = self.pointer.as_ref().map(|(seat, _)| seat.clone());
                self.click = seat.map(|seat| (seat, serial));
            }
            match event.kind {
                PointerEventKind::Enter { .. } => {
                    let at = self.pointer_at(event.position, None);
                    self.sight.entered(at, Instant::now());
                }
                PointerEventKind::Motion { .. } => {
                    let to = self.pointer_at(event.position, None);
                    self.sight.moved(to);
                }
                PointerEventKind::Press { button, .. } if button == BTN_LEFT => {
                    self.moved |= self.sight.refuses_press(Instant::now());
                    self.pointer_at(event.position, Some(Mouse::ButtonPressed(Left)));
                }
                PointerEventKind::Release { button, .. } if button == BTN_LEFT => {
                    self.pointer_at(event.position, Some(Mouse::ButtonReleased(Left)));
                }
                PointerEventKind::Leave { .. } => self.events.extend(gone()),
                _ => {}
            }
        }
    }
}

/// A finger does what the pointer does with its left button.
impl TouchHandler for Shell {
    fn down(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_touch::WlTouch,
        serial: u32,
        _: u32,
        surface: wl_surface::WlSurface,
        id: i32,
        position: (f64, f64),
    ) {
        if self.finger.is_none() && self.is_ours(&surface) {
            self.finger = Some(id);
            self.click = self.touch.as_ref().map(|(seat, _)| (seat.clone(), serial));
            self.moved |= self.sight.refuses_press(Instant::now());
            let press = mouse::Event::ButtonPressed(mouse::Button::Left);
            self.pointer_at(position, Some(press));
        }
    }

    fn up(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_touch::WlTouch,
        _: u32,
        _: u32,
        id: i32,
    ) {
        if self.finger.take_if(|finger| *finger == id).is_none() {
            return;
        }
        // Where it was last: a finger that left has no place of its own.
        let release = mouse::Event::ButtonReleased(mouse::Button::Left);
        let last = self
            .events
            .last()
            .map_or_else(|| self.painter.cursor, |(_, at)| *at);
        self.events.push((Event::Mouse(release), last));
        self.events.extend(gone());
    }

    fn motion(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_touch::WlTouch,
        _: u32,
        id: i32,
        position: (f64, f64),
    ) {
        if self.finger == Some(id) {
            self.pointer_at(position, None);
        }
    }

    fn shape(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_touch::WlTouch,
        _: i32,
        _: f64,
        _: f64,
    ) {
    }

    fn orientation(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_touch::WlTouch,
        _: i32,
        _: f64,
    ) {
    }

    fn cancel(&mut self, _: &Connection, _: &QueueHandle<Self>, _: &wl_touch::WlTouch) {
        self.finger = None;
        self.events.extend(gone());
    }
}

impl CompositorHandler for Shell {
    fn scale_factor_changed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        surface: &wl_surface::WlSurface,
        factor: i32,
    ) {
        if self.is_ours(surface) {
            self.scale = factor;
            self.redraw = true;
        }
    }

    fn surface_enter(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        surface: &wl_surface::WlSurface,
        _: &wl_output::WlOutput,
    ) {
        self.moved |= self.is_ours(surface);
    }

    fn transform_changed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_surface::WlSurface,
        _: wl_output::Transform,
    ) {
    }

    fn frame(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        surface: &wl_surface::WlSurface,
        _: u32,
    ) {
        if self.is_ours(surface) {
            self.moved |= self.sight.shown(Instant::now());
        }
    }

    fn surface_leave(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_surface::WlSurface,
        _: &wl_output::WlOutput,
    ) {
    }
}

impl SeatHandler for Shell {
    fn seat_state(&mut self) -> &mut SeatState {
        &mut self.seats
    }

    fn new_seat(&mut self, _: &Connection, _: &QueueHandle<Self>, _: wl_seat::WlSeat) {}

    fn new_capability(
        &mut self,
        _: &Connection,
        qh: &QueueHandle<Self>,
        _: wl_seat::WlSeat,
        _: Capability,
    ) {
        self.follow_seats(qh, None);
    }

    fn remove_capability(
        &mut self,
        _: &Connection,
        qh: &QueueHandle<Self>,
        seat: wl_seat::WlSeat,
        capability: Capability,
    ) {
        match capability {
            Capability::Pointer => self.drop_pointer(&seat),
            Capability::Touch => self.drop_touch(&seat),
            _ => {}
        }
        self.follow_seats(qh, None);
    }

    fn remove_seat(&mut self, _: &Connection, qh: &QueueHandle<Self>, seat: wl_seat::WlSeat) {
        self.drop_pointer(&seat);
        self.drop_touch(&seat);
        // It is still in the list.
        self.follow_seats(qh, Some(&seat));
    }
}

impl OutputHandler for Shell {
    fn output_state(&mut self) -> &mut OutputState {
        &mut self.outputs
    }

    fn new_output(&mut self, _: &Connection, _: &QueueHandle<Self>, _: wl_output::WlOutput) {}

    fn update_output(&mut self, _: &Connection, _: &QueueHandle<Self>, _: wl_output::WlOutput) {}

    fn output_destroyed(&mut self, _: &Connection, _: &QueueHandle<Self>, _: wl_output::WlOutput) {}
}

impl ShmHandler for Shell {
    fn shm_state(&mut self) -> &mut Shm {
        &mut self.shm
    }
}

impl ProvidesRegistryState for Shell {
    fn registry(&mut self) -> &mut RegistryState {
        &mut self.registry
    }
    sctk::registry_handlers![OutputState, SeatState];
}

sctk::delegate_activation!(Shell);
sctk::delegate_compositor!(Shell);
sctk::delegate_output!(Shell);
sctk::delegate_shm!(Shell);
sctk::delegate_seat!(Shell);
sctk::delegate_pointer!(Shell);
sctk::delegate_touch!(Shell);
sctk::delegate_layer!(Shell);
sctk::delegate_registry!(Shell);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Startup;
    use sctk::reexports::client::{protocol::wl_callback, Dispatch};
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    #[derive(Default)]
    struct Heard(u32);

    impl Dispatch<wl_callback::WlCallback, ()> for Heard {
        fn event(
            heard: &mut Self,
            _: &wl_callback::WlCallback,
            _: wl_callback::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {
            heard.0 += 1;
        }
    }

    /// Answers the `wl_display.sync` that comes first.
    fn answer_sync(theirs: &mut UnixStream) {
        let mut request = [0; 12];
        theirs.read_exact(&mut request).unwrap();
        let id = u32::from_ne_bytes(request[8..].try_into().unwrap());
        // wl_callback.done: the object, the size and number, the data.
        for word in [id, 12 << 16, 0] {
            theirs.write_all(&word.to_ne_bytes()).unwrap();
        }
    }

    /// The far end of the socket answers one `wl_display.sync` and then says
    /// nothing more. The loop took a whole processor core from there on, and
    /// its end was a panic.
    #[test]
    fn the_loop_sleeps_when_nothing_happens_and_ends_with_the_tray() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let conn = Connection::from_socket(ours).unwrap();
        let queue = conn.new_event_queue::<Heard>();
        conn.display().sync(&queue.handle(), ());
        let far_end = std::thread::spawn(move || {
            answer_sync(&mut theirs);
            theirs
        });
        let out = Box::new(std::io::sink());
        let (window, _) = PromptWindow::new(Startup::default(), out);
        let later = async { tokio::time::sleep(Duration::from_millis(600)).await };
        let tray_gone = iced::Task::perform(later, |()| Message::TrayGone);
        let (mut heard, mut turns) = (Heard::default(), 0);
        let done = serve(&conn, queue, window, tray_gone, |queue, _, _, _| {
            turns += 1;
            queue.dispatch_pending(&mut heard)?;
            Ok(())
        });
        assert!(done.is_ok(), "{done:?}");
        assert_eq!(heard.0, 1);
        assert!(turns < 20, "{turns} turns in 0.6 s");
        drop(far_end.join());
    }

    /// The app's clock ticks every 400 ms. With frames as slow as that, no click
    /// was read for as long as the card was up.
    #[test]
    fn the_socket_is_read_though_a_message_waits_after_every_frame() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let conn = Connection::from_socket(ours).unwrap();
        let queue = conn.new_event_queue::<Heard>();
        conn.display().sync(&queue.handle(), ());
        conn.flush().unwrap();
        answer_sync(&mut theirs);
        let out = Box::new(std::io::sink());
        let (window, _) = PromptWindow::new(Startup::default(), out);
        let (mut heard, mut frames) = (Heard::default(), 0);
        let nothing = iced::Task::none();
        let done = serve(&conn, queue, window, nothing, |queue, _, engine, _| {
            frames += 1;
            queue.dispatch_pending(&mut heard)?;
            engine.spawn(iced::Task::done(if heard.0 > 0 || frames == 200 {
                Message::TrayGone
            } else {
                Message::Tick
            }));
            std::thread::sleep(Duration::from_millis(5));
            Ok(())
        });
        assert!(done.is_ok(), "{done:?}");
        assert_eq!(heard.0, 1, "after {frames} frames");
    }

    /// The daemon holds up to 128 prompts for a user. With a frame for each,
    /// the last was named to the tray only after the 3 s that one waits.
    #[test]
    fn everything_that_waits_is_taken_in_before_the_next_frame() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let conn = Connection::from_socket(ours).unwrap();
        let out = Box::new(std::io::sink());
        let (window, _) = PromptWindow::new(Startup::default(), out);
        let all = std::iter::repeat_n(Message::Tick, 128).chain([Message::TrayGone]);
        let first = iced::Task::run(futures::stream::iter(all), |message| message);
        let mut frames = 0;
        let queue = conn.new_event_queue::<Heard>();
        let done = serve(&conn, queue, window, first, |_, _, _, news| {
            if news {
                frames += 1;
                std::thread::sleep(Duration::from_millis(14));
            }
            Ok(())
        });
        assert!(done.is_ok(), "{done:?}");
        assert!(frames < 20, "{frames} frames for 129 messages");
    }

    /// As little of a compositor as [`Shell::new`] and two seats need: it says
    /// what there is, and that it has read what it was sent.
    struct FarEnd(UnixStream);

    impl FarEnd {
        const GLOBALS: [(&str, u32); 5] = [
            ("wl_compositor", 4),
            ("wl_shm", 1),
            ("zwlr_layer_shell_v1", 4),
            ("wl_seat", 5),
            ("wl_seat", 5),
        ];

        fn send(&mut self, object: u32, opcode: u32, args: &[u32]) {
            let size = 8 + 4 * args.len() as u32;
            for word in [&[object, size << 16 | opcode], args].concat() {
                self.0.write_all(&word.to_ne_bytes()).unwrap();
            }
        }

        fn serve(mut self) {
            let mut head = [0; 8];
            while self.0.read_exact(&mut head).is_ok() {
                let word = |bytes: &[u8]| u32::from_ne_bytes(bytes[..4].try_into().unwrap());
                let (object, what) = (word(&head), word(&head[4..]));
                let mut args = vec![0; (what >> 16) as usize - 8];
                self.0.read_exact(&mut args).unwrap();
                match (object, what & 0xffff) {
                    // wl_display.sync: wl_callback.done.
                    (1, 0) => self.send(word(&args), 0, &[0]),
                    // wl_display.get_registry: wl_registry.global for each.
                    (1, 1) => {
                        for (name, (interface, version)) in (1..).zip(Self::GLOBALS) {
                            let mut text = interface.as_bytes().to_vec();
                            text.resize(interface.len() / 4 * 4 + 4, 0);
                            let mut global = vec![name, interface.len() as u32 + 1];
                            global.extend(text.chunks(4).map(word));
                            global.push(version);
                            self.send(word(&args), 0, &global);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Another seat's mouse was unplugged, and the window let go of the one it
    /// listened to; when that one went, it did not listen to the other.
    #[test]
    fn a_seat_that_loses_its_pointer_leaves_the_card_to_the_other() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut far_end = FarEnd(theirs.try_clone().unwrap());
        let serving = std::thread::spawn(move || FarEnd(theirs).serve());
        let conn = Connection::from_socket(ours).unwrap();
        let (globals, mut queue) = registry_queue_init::<Shell>(&conn).unwrap();
        let mut shell = Shell::new(&globals, &queue.handle()).unwrap();
        let seats: Vec<wl_seat::WlSeat> = shell.seats.seats().collect();
        let [first, second] = [&seats[0], &seats[1]];
        let listening = |shell: &Shell| {
            let pointer = shell.pointer.as_ref().map(|(seat, _)| seat.clone());
            [pointer, shell.touch.as_ref().map(|(seat, _)| seat.clone())]
        };
        // wl_seat.capabilities: 1 is a pointer, 4 is touch.
        for (seat, has, listened_to) in [
            (first, 0, [None, None]),
            (second, 1, [Some(second), None]),
            (first, 5, [Some(second), Some(first)]),
            (first, 4, [Some(second), Some(first)]),
            (first, 5, [Some(second), Some(first)]),
            (second, 4, [Some(first), Some(first)]),
            (first, 1, [Some(first), Some(second)]),
        ] {
            shell.finger = Some(0);
            let had = listening(&shell);
            far_end.send(seat.id().protocol_id(), 0, &[has]);
            queue.roundtrip(&mut shell).unwrap();
            let now = listening(&shell);
            assert_eq!(now.each_ref().map(Option::as_ref), listened_to);
            let lost = |i: usize| had[i].is_some() && had[i] != now[i];
            assert_eq!(shell.finger.is_none(), lost(1));
            // Only then is what was pressed forgotten.
            assert_eq!(shell.events.drain(..).count() > 0, lost(0) || lost(1));
        }
        // wl_registry.global_remove: the first seat is gone altogether.
        far_end.send(second.id().protocol_id(), 0, &[5]);
        far_end.send(globals.registry().id().protocol_id(), 1, &[4]);
        queue.roundtrip(&mut shell).unwrap();
        assert_eq!(
            listening(&shell),
            [Some(second.clone()), Some(second.clone())]
        );
        drop((shell, queue, globals, conn));
        far_end.0.shutdown(std::net::Shutdown::Both).unwrap();
        serving.join().unwrap();
    }
}
