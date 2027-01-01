//! behavops: ホストのログとプロセスの起動を見張り、怪しい動きと普段と違う動きを Slack に知らせる

pub mod app;
pub mod audit;
pub mod config;
pub mod detect;
pub mod journal;
pub mod notify;
pub mod store;
pub mod util;
