pub mod blocked;
pub mod live;
pub mod preferences;
pub mod prompts;
pub mod rules;
pub mod sidebar;
pub mod stats;

/// `element` laid out for real in `width` by the software renderer, which
/// needs no display.
#[cfg(test)]
pub(crate) fn lay_out(
    mut element: iced::Element<'_, crate::app::Message>,
    width: f32,
) -> iced::advanced::layout::Node {
    use iced::advanced::{layout::Limits, renderer::Headless, widget::Tree};
    let renderer = futures::executor::block_on(<iced::Renderer as Headless>::new(
        iced::Font::DEFAULT,
        iced::Pixels(16.0),
        Some("tiny-skia"),
    ))
    .expect("a software renderer");
    let mut tree = Tree::new(element.as_widget());
    let limits = Limits::new(iced::Size::ZERO, iced::Size::new(width, f32::INFINITY));
    element
        .as_widget_mut()
        .layout(&mut tree, &renderer, &limits)
}
