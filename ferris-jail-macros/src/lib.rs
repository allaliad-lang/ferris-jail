//! Macro for [`ferris-jail`](`https://github.com/allaliad-lang/ferris-jail`)

use quote::quote;
use syn::{ItemFn, parse_macro_input};
extern crate proc_macro;

fn is_cfg(attr: &syn::Attribute) -> bool {
    attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr")
}

#[proc_macro_attribute]
pub fn main(
    _attr: proc_macro::TokenStream,
    item: proc_macro::TokenStream,
) -> proc_macro::TokenStream {
    let function = parse_macro_input!(item);

    let ItemFn {
        attrs, sig, block, ..
    } = function;

    let (cfg_attrs, other_attrs): (Vec<_>, Vec<_>) = attrs.into_iter().partition(is_cfg);
    let output = &sig.output;

    let expanded = if sig.asyncness.is_some() {
        quote! {
            #(#cfg_attrs)*
            fn main() #output {
                ::ferris_jail::init();
                #(#other_attrs)*
                async fn __ferris_jail_main() #output #block
                __ferris_jail_main()
            }
        }
    } else {
        quote! {
            #(#cfg_attrs)*
            #(#other_attrs)*
            #sig {
                ::ferris_jail::init();
                #block
            }
        }
    };
    expanded.into()
}
