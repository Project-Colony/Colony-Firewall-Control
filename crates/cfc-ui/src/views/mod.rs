pub mod blocked;
pub mod live;
pub mod preferences;
pub mod prompts;
pub mod rules;
pub mod sidebar;
pub mod stats;

/// The software renderer, which needs no display. It has the app's own fonts,
/// as in `main`: with the system's, a text is as wide as the machine decides.
#[cfg(test)]
fn renderer() -> iced::Renderer {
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
pub(crate) fn lay_out(
    mut element: iced::Element<'_, crate::app::Message>,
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
pub(crate) fn clicks(
    mut element: iced::Element<'_, crate::app::Message>,
    width: f32,
) -> Vec<crate::app::Message> {
    use iced::advanced::{clipboard, layout, widget::Tree, Layout, Shell};
    use iced::mouse::{Button, Cursor, Event};
    const STEP: usize = 8;
    let renderer = renderer();
    let mut tree = Tree::new(element.as_widget());
    let limits = layout::Limits::new(iced::Size::ZERO, iced::Size::new(width, 2_000.0));
    let node = element
        .as_widget_mut()
        .layout(&mut tree, &renderer, &limits);
    let layout = Layout::new(&node);
    let area = layout.bounds();
    let mut messages = Vec::new();
    for y in (0..area.height as usize).step_by(STEP) {
        for x in (0..area.width as usize).step_by(STEP) {
            let cursor = Cursor::Available(iced::Point::new(x as f32, y as f32));
            for event in [
                Event::ButtonPressed(Button::Left),
                Event::ButtonReleased(Button::Left),
            ] {
                element.as_widget_mut().update(
                    &mut tree,
                    &iced::Event::Mouse(event),
                    layout,
                    cursor,
                    &renderer,
                    &mut clipboard::Null,
                    &mut Shell::new(&mut messages),
                    &area,
                );
            }
        }
    }
    messages
}
