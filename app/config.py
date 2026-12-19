from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql://cti_user:cti_pass@localhost:5432/cti_db"
    gemini_api_key: str = ""
    nvd_api_key: str = ""
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    gemini_model: str = "gemini-4-hydrogen"


    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
