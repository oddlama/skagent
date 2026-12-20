//! Finding what went wrong in an error, by its type.
//!
//! A typed error gets into an [`anyhow::Error`] two ways: as the error or one
//! of its sources (`Error::new(T)`, `?` on a `Result<_, T>`, `T` as the source
//! of another error), or as a context (`.context(T)`). anyhow's
//! `downcast_ref` finds the error and every context above it, but no source
//! further down; `chain()` yields every source, but a context only as
//! anyhow's wrapper around it, which no downcast takes for `T`. Each alone
//! missed some (`RanOutAMomentAgo`, a context, went unseen in the chain, and
//! the popup said a failure twice). [`find`] looks both ways; clippy refuses
//! anyhow's `downcast_ref` anywhere else (`clippy.toml`).

/// The `T` in `error`: a context attached with `.context(T)`, the error
/// itself, or any error in its chain of sources, in that order.
#[must_use]
pub fn find<T>(error: &anyhow::Error) -> Option<&T>
where
    T: std::error::Error + Send + Sync + 'static,
{
    #[expect(
        clippy::disallowed_methods,
        reason = "the one place that looks at contexts, and the sources besides"
    )]
    let context = error.downcast_ref::<T>();
    context.or_else(|| error.chain().find_map(|cause| cause.downcast_ref::<T>()))
}

/// Whether `error` has a `T` anywhere [`find`] looks.
#[must_use]
pub fn has<T>(error: &anyhow::Error) -> bool
where
    T: std::error::Error + Send + Sync + 'static,
{
    find::<T>(error).is_some()
}
