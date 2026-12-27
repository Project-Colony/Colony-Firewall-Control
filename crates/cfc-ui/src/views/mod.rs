pub mod blocked;
pub mod incoming;
pub mod live;
pub mod preferences;
pub mod prompt_window;
pub mod prompts;
pub mod rule_table;
pub mod rules;
pub mod sidebar;
pub mod stats;

/// The software renderer, which needs no display. It has the app's own fonts,
/// as in `main`: with the system's, a text is as wide as the machine decides.
#[cfg(test)]
pub(crate) fn renderer() -> iced::Renderer {
    static FONTS: std::sync::Once = std::sync::Once::new();
    FONTS.call_once(|| {
        let mut system = iced::advanced::graphics::text::font_system()
            .write()
            .expect("the font system");
        for font in colony_ui::fonts::BYTES {
            system.load_font(font.into());
        }
    });
    futures::executor::block_on(<iced::Renderer as iced::advanced::renderer::Headless>::new(
        iced::Font::DEFAULT,
        iced::Pixels(16.0),
        Some("tiny-skia"),
    ))
    .expect("a software renderer")
}

/// `element` laid out for real in `width`.
#[cfg(test)]
pub(crate) fn lay_out<Message>(
    mut element: iced::Element<'_, Message>,
    width: f32,
) -> iced::advanced::layout::Node {
    use iced::advanced::{layout::Limits, widget::Tree};
    let renderer = renderer();
    let mut tree = Tree::new(element.as_widget());
    let limits = Limits::new(iced::Size::ZERO, iced::Size::new(width, f32::INFINITY));
    element
        .as_widget_mut()
        .layout(&mut tree, &renderer, &limits)
}

/// What `element`, laid out in `width`, sends when every spot of it is
/// clicked in turn.
#[cfg(test)]
pub(crate) fn clicks<Message>(element: iced::Element<'_, Message>, width: f32) -> Vec<Message> {
    clicks_and(element, width, &[])
}

/// [`clicks`], with `then` after each of them: a key in a field, for one.
#[cfg(test)]
pub(crate) fn clicks_and<Message>(
    element: iced::Element<'_, Message>,
    width: f32,
    then: &[iced::Event],
) -> Vec<Message> {
    let columns: Vec<usize> = (0..width as usize).step_by(CLICK_STEP).collect();
    let sent = clicks_in(element, width, &columns, then);
    sent.into_iter().map(|(_, message)| message).collect()
}

/// How far apart the spots are that these click.
#[cfg(test)]
const CLICK_STEP: usize = 8;

/// [`clicks_and`] in these columns alone, each message with how far down the
/// spot is.
#[cfg(test)]
pub(crate) fn clicks_in<Message>(
    mut element: iced::Element<'_, Message>,
    width: f32,
    columns: &[usize],
    then: &[iced::Event],
) -> Vec<(usize, Message)> {
    use iced::advanced::{clipboard, layout, widget::Tree, Layout, Shell};
    use iced::mouse::{Button, Cursor, Event};
    let renderer = renderer();
    let mut tree = Tree::new(element.as_widget());
    let limits = layout::Limits::new(iced::Size::ZERO, iced::Size::new(width, 2_000.0));
    let node = element
        .as_widget_mut()
        .layout(&mut tree, &renderer, &limits);
    let layout = Layout::new(&node);
    let area = layout.bounds();
    let mut all = Vec::new();
    for y in (0..area.height as usize).step_by(CLICK_STEP) {
        for &x in columns {
            let cursor = Cursor::Available(iced::Point::new(x as f32, y as f32));
            let mut messages = Vec::new();
            let click = [
                iced::Event::Mouse(Event::ButtonPressed(Button::Left)),
                iced::Event::Mouse(Event::ButtonReleased(Button::Left)),
            ];
            for event in click.iter().chain(then) {
                element.as_widget_mut().update(
                    &mut tree,
                    event,
                    layout,
                    cursor,
                    &renderer,
                    &mut clipboard::Null,
                    &mut Shell::new(&mut messages),
                    &area,
                );
            }
            all.extend(messages.into_iter().map(|message| (y, message)));
        }
    }
    all
}

/// What a window of 1024 px, and one of 760 px, leave for the content of a tab.
/// Above 1.3 the smaller window has no room for the title of any form.
#[cfg(test)]
pub(crate) fn rooms() -> Vec<f32> {
    let windows = if colony_ui::font_scale() > 1.3 {
        &[1024.0][..]
    } else {
        &[1024.0, 760.0]
    };
    windows.iter().copied().map(room_in).collect()
}

/// What a window of this width leaves for the content of a tab beside the
/// sidebar, in the text size of the moment.
#[cfg(test)]
pub(crate) fn room_in(window: f32) -> f32 {
    window - sidebar::SIDEBAR_WIDTH * colony_ui::font_scale() - 48.0
}

/// The texts of `element`, one per line.
#[cfg(test)]
pub(crate) fn texts<Message>(mut element: iced::Element<'_, Message>) -> String {
    use iced::advanced::widget::{operation::Operation, Id, Tree};
    use iced::advanced::{layout::Limits, Layout};
    struct Texts(Vec<String>);
    impl Operation for Texts {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
        fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
            self.0.push(text.to_string());
        }
    }
    let renderer = renderer();
    let mut tree = Tree::new(element.as_widget());
    let limits = Limits::new(iced::Size::ZERO, iced::Size::new(760.0, 20_000.0));
    let widget = element.as_widget_mut();
    let node = widget.layout(&mut tree, &renderer, &limits);
    let mut texts = Texts(Vec::new());
    widget.operate(&mut tree, Layout::new(&node), &renderer, &mut texts);
    texts.0.join("\n")
}

/// Checks that `element`, laid out in `width`, shows each of its texts whole:
/// inside its own place, inside everything around it, and inside `width`.
#[cfg(test)]
pub(crate) fn check_texts<Message>(
    mut element: iced::Element<'_, Message>,
    width: f32,
    case: &str,
) {
    use iced::advanced::graphics::text::Paragraph;
    use iced::advanced::widget::{operation::Operation, text::State, tree::Tag, Id, Tree};
    use iced::advanced::{layout::Limits, Layout};
    use iced::Rectangle;

    /// The texts, each with its place and the places it is in.
    #[derive(Default)]
    struct Texts {
        entered: Option<Rectangle>,
        around: Vec<Rectangle>,
        found: Vec<(String, Rectangle, Vec<Rectangle>)>,
    }
    impl Operation for Texts {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            let entered = self.entered.take();
            self.around.extend(entered);
            operate(self);
            entered.and_then(|_| self.around.pop());
        }
        fn container(&mut self, _: Option<&Id>, bounds: Rectangle) {
            self.entered = Some(bounds);
        }
        fn text(&mut self, _: Option<&Id>, bounds: Rectangle, text: &str) {
            let around = self.around.clone();
            self.found.push((text.to_string(), bounds, around));
        }
    }
    /// How large each of them is once it is shaped.
    fn shaped(tree: &Tree, into: &mut Vec<iced::Size>) {
        if tree.tag == Tag::of::<State<Paragraph>>() {
            let text = tree.state.downcast_ref::<State<Paragraph>>();
            into.push(iced::advanced::text::Paragraph::min_bounds(text.raw()));
        }
        tree.children.iter().for_each(|child| shaped(child, into));
    }

    let renderer = renderer();
    let mut tree = Tree::new(element.as_widget());
    let limits = Limits::new(iced::Size::ZERO, iced::Size::new(width, 20_000.0));
    let widget = element.as_widget_mut();
    let node = widget.layout(&mut tree, &renderer, &limits);
    let mut texts = Texts::default();
    widget.operate(&mut tree, Layout::new(&node), &renderer, &mut texts);
    let mut sizes = Vec::new();
    shaped(&tree, &mut sizes);
    assert!(!sizes.is_empty(), "{case}: no text");
    assert_eq!(sizes.len(), texts.found.len(), "{case}");
    let drawn = texts.found.iter().zip(sizes);
    for ((text, place, around), size) in drawn.filter(|((text, ..), _)| !text.is_empty()) {
        let own = size.width <= place.width + 1.0 && size.height <= place.height + 1.0;
        assert!(
            own,
            "{case}, {width}: {text:?} needs {size:?}, has {place:?}"
        );
        let page = Rectangle::with_size(iced::Size::new(width, f32::INFINITY));
        for around in around.iter().chain([&page]) {
            let inside = place.x >= around.x - 0.5
                && place.y >= around.y - 0.5
                && place.x + place.width <= around.x + around.width + 1.0
                && place.y + place.height <= around.y + around.height + 1.0;
            assert!(
                inside,
                "{case}, {width}: {text:?} at {place:?} leaves {around:?}"
            );
        }
    }
}
