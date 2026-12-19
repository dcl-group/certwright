//! Fixed synthetic requests for RFC 8555 §§6.2–6.5 and 7.5.1.
//! Node.js 26 generated an ephemeral P-256 point with a leading zero in y,
//! signed the original indented headers (RFC 7515 §5.1) and verified each
//! IEEE-P1363 signature (RFC 7518 §3.4). The private keys were discarded.

pub(super) const HOST: &str = "localhost:443";
pub(super) const TARGET: &str = "/c%43?x=%2f&x=&";
pub(super) const URL: &str = "https://localhost:443/c%43?x=%2f&x=&";
pub(super) const KID: &str = "https://localhost:443/acct/%41?";
pub(super) const POINT: [u8; 65] = [
    4, 193, 205, 99, 202, 102, 161, 73, 239, 173, 12, 124, 199, 75, 77, 116, 213, 179, 177, 63,
    157, 217, 189, 169, 149, 128, 80, 97, 51, 196, 106, 38, 90, 0, 45, 114, 137, 239, 249, 118, 73,
    196, 59, 201, 255, 112, 3, 66, 160, 99, 52, 30, 168, 94, 211, 251, 130, 113, 197, 68, 237, 115,
    237, 186, 26,
];

#[derive(Clone, Copy)]
pub(super) struct Vector {
    pub(super) nonce: &'static str,
    pub(super) protected: &'static str,
    pub(super) payload: &'static str,
    pub(super) signature: &'static str,
}

pub(super) const FIRST: Vector = Vector {
    nonce: "b25lLXRpbWUtMQ",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImp3ayI6",
        "IHsKICAia3R5IjogIkVDIiwKICAieCI6ICJ3YzFqeW1haFNlLXRESHpIUzAxMDFiT3hQNTNadmFt",
        "VmdGQmhNOFJxSmxvIiwKICAieSI6ICJBQzF5aWVfNWRrbkVPOG5fY0FOQ29HTTBIcWhlMF91Q2Nj",
        "VkU3WFB0dWhvIiwKICAiY3J2IjogIlAtMjU2IgogfSwKICJub25jZSI6ICJiMjVsTFhScGJXVXRN",
        "USIsCiAiYWxnIjogIkVTMjU2Igp9",
    ),
    payload: "e30",
    signature: "7lUGEXWHZXC-uR4CEgiv9Z0t3wbqfw0SAhgMU13SYG9ijfuN7IUctXyoYwb4hBQ_90Ef27OB6SJMFpe21U_jDg",
};

pub(super) const RETRY: Vector = Vector {
    nonce: "b25lLXRpbWUtMg",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImp3ayI6",
        "IHsKICAia3R5IjogIkVDIiwKICAieCI6ICJ3YzFqeW1haFNlLXRESHpIUzAxMDFiT3hQNTNadmFt",
        "VmdGQmhNOFJxSmxvIiwKICAieSI6ICJBQzF5aWVfNWRrbkVPOG5fY0FOQ29HTTBIcWhlMF91Q2Nj",
        "VkU3WFB0dWhvIiwKICAiY3J2IjogIlAtMjU2IgogfSwKICJub25jZSI6ICJiMjVsTFhScGJXVXRN",
        "ZyIsCiAiYWxnIjogIkVTMjU2Igp9",
    ),
    payload: "e30",
    signature: "ms7ASkDIJ5lTV_IUEtNsKrne1zdIOMt0dBxXiPwEQRXwVL7DBPKjV84NaesHOxSNWdOZdZc1pIGKO4JWNvaFlg",
};

pub(super) const READ: Vector = Vector {
    nonce: "b25lLXRpbWUtMw",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImtpZCI6",
        "ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYWNjdC8lNDE_IiwKICJub25jZSI6ICJiMjVsTFhScGJX",
        "VXRNdyIsCiAiYWxnIjogIkVTMjU2Igp9",
    ),
    payload: "",
    signature: "0l_fpIdjbhVt1gxNQ8__HtnQbCDHasOLTRyfYLW3P9z9n0BeuQU0_inuAvbw7A_TGjBeGykUedkPVpkUIcSItA",
};

pub(super) const ACK: Vector = Vector {
    nonce: "b25lLXRpbWUtNA",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImtpZCI6",
        "ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYWNjdC8lNDE_IiwKICJub25jZSI6ICJiMjVsTFhScGJX",
        "VXROQSIsCiAiYWxnIjogIkVTMjU2Igp9",
    ),
    payload: "e30",
    signature: "WKCx847LJFUZKK-swrfzOg9h1pRUEBHPMZhQ6T2ecMQjPhYERJO-Ft9nsuoO3ezd3AxPfY58ZdXucnD6EXgLfw",
};

pub(super) const SUBSTITUTE: Vector = Vector {
    nonce: "b25lLXRpbWUtNQ",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImp3ayI6",
        "IHsKICAia3R5IjogIkVDIiwKICAieCI6ICJIZW8wdVh4SDQ5TjR2S2JEVjBWUkc5Qjd5NnJFck0y",
        "VzhNVFVhZkhBd3N3IiwKICAieSI6ICJYNmtoMkwxTGpmUm9vMlBfa3RzeTJzQW9TX296WVk5YWYx",
        "M1MtVjRXc1BFIiwKICAiY3J2IjogIlAtMjU2IgogfSwKICJub25jZSI6ICJiMjVsTFhScGJXVXRO",
        "USIsCiAiYWxnIjogIkVTMjU2Igp9",
    ),
    payload: "e30",
    signature: "xpz9PPLMnJHmbFVLv6ZfbpdS-r7xN8IwBFfMPJbeqsfj-wPvbcy51MRUty6jlMUXG_NvEndpzKTXER2-ARqMZQ",
};

pub(super) const WRONG_SIGNER: Vector = Vector {
    nonce: "b25lLXRpbWUtNg",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImtpZCI6",
        "ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYWNjdC8lNDE_IiwKICJub25jZSI6ICJiMjVsTFhScGJX",
        "VXROZyIsCiAiYWxnIjogIkVTMjU2Igp9",
    ),
    payload: "",
    signature: "XMc09QnDBG75nOgc_MdZojv04eerlffzivnRwu512X3ivbz323VSD6LqMSY06IwDgiJZSCesGUUFLZMbgJJUWg",
};

pub(super) const DUPLICATE: Vector = Vector {
    nonce: "b25lLXRpbWUtNw",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImtpZCI6",
        "ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYWNjdC8lNDE_IiwKICJub25jZSI6ICJiMjVsTFhScGJX",
        "VXROdyIsCiAiYWxnIjogIkVTMjU2IgosIm5cdTAwNmZuY2UiOiJiMjVsTFhScGJXVXROdyJ9",
    ),
    payload: "",
    signature: "msSV7aOR6x3a-8NnOg7xjZq9kmdTHm-4OEraouuPcrFVkAlhGRy9zpA4qtCtUTJCzAZkbvBWERN8f8JLOb9CWQ",
};

pub(super) const UNKNOWN: Vector = Vector {
    nonce: "b25lLXRpbWUtOA",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImtpZCI6",
        "ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYWNjdC8lNDE_IiwKICJub25jZSI6ICJiMjVsTFhScGJX",
        "VXRPQSIsCiAiYWxnIjogIkVTMjU2IgosImI2NCI6dHJ1ZX0",
    ),
    payload: "",
    signature: "LZ3Xd60_6p4qIoc3bgYifx3WoUVFewsIgT5LKMd_sziKMZZV0q_9BCnZzP77oT4qUytiBLiX7ikhreMpbuRxcw",
};

// LARGE signs 262,000 groups of three spaces followed by braces. Only the suffix is stored.

pub(super) const LARGE: Vector = Vector {
    nonce: "b25lLXRpbWUtOQ",
    protected: concat!(
        "ewogInVybCI6ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYyU0Mz94PSUyZiZ4PSYiLAogImtpZCI6",
        "ICJodHRwczovL2xvY2FsaG9zdDo0NDMvYWNjdC8lNDE_IiwKICJub25jZSI6ICJiMjVsTFhScGJX",
        "VXRPUSIsCiAiYWxnIjogIkVTMjU2Igp9",
    ),
    payload: "e30",
    signature: "UIojV8HAJinXy9JrnzHnaTj1-Qo1UjkTZKpArObh4GXw-c1213k0RluVwRcWgV7j1UzdBIDW_OqRccoWPfTB3Q",
};
