//! Stands in for `tracing-attributes` during the extraction: `#[instrument]` changes nothing.
use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn instrument(_args: TokenStream, item: TokenStream) -> TokenStream {
    item
}
