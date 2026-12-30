use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("刷机包错误：{0}")]
    Package(String),

    #[error("安全拦截：{0}")]
    Safety(String),

    #[error("sdat2img 还原失败：{0}")]
    Sdat2Img(String),

    #[error("ext4 魔数校验失败：{0}")]
    Ext4Magic(String),

    #[error("设备错误：{0}")]
    Device(String),

    #[error("工具链错误：{0}")]
    Tool(String),

    #[error("下载错误：{0}")]
    Download(String),

    #[error("备份错误：{0}")]
    Backup(String),

    #[error("线刷错误：{0}")]
    Flash(String),

    #[error("Root 修补错误：{0}")]
    Root(String),

    #[error("存储目录错误：{0}")]
    Storage(String),

    #[error("IO 错误：{0}")]
    Io(#[from] std::io::Error),
}

pub type AppResult<T> = Result<T, AppError>;
