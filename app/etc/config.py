from pathlib import Path
from logging import Logger
import yaml
import sys

from pydantic import BaseModel, Field, field_validator, model_validator, error_wrappers
from pydantic_settings import BaseSettings

from etc.ONEFS_PRIVS import onefs_privs

class SSHConfig(BaseModel):
    user            : str
    port            : int = 22
    private_key_path: Path = None
    timeout         : int = 10

    @field_validator("private_key_path")
    @classmethod
    def key_must_exist(cls, v: Path):
        if not v.exists():
            raise ValueError(f"SSH key not found: {v}")
        return v

class ConsoleLoggingConfig(BaseModel):
    enabled: bool = True

class FileLoggingConfig(BaseModel):
    enabled     : bool = False
    path        : Path
    max_bytes   : int = 10_000_000
    backup_count: int = 5

    @field_validator("path")
    @classmethod
    def ensure_parent_exists(cls, v: Path):
        v.parent.mkdir(parents=True, exist_ok=True)
        return v

class appConfig(BaseModel):
    VERSION         : str = "0.0.1"
    TITLE           : str = "PowerScale Hardlink API"
    port            : int
    privileges      : list
    group           : str  | None = None
    pathlist        : list | None = None

    @field_validator("privileges")
    @classmethod
    def validate_privileges(cls, privileges: list): 
        for priv in privileges :
            if priv not in onefs_privs :
                raise ValueError(f"Invalid privilege: {priv}")
        return privileges
    
    @field_validator("pathlist")
    @classmethod
    def validate_pathlist(cls, pathlist: list): 
        for path in pathlist :
            if not isinstance(path, str) or not path.startswith('/ifs') :
                raise ValueError(f"Invalid path: {path}")
        return pathlist 

class RemoteServerConfig(BaseModel):
    hostname    : str
    PAPI_hostname: str | None = None
    papi_port   : int = 443
    ssh         : SSHConfig
    zones       : list

    @model_validator(mode="before")
    def set_target_from_source(cls, data: dict):
        """
        If `AZhostname` is missing/empty, set it to the same value as `hostname`.
        Treat None, empty string, and whitespace-only strings as empty.
        """
        if not isinstance(data, dict):
            return data  # let pydantic handle other input shapes

        def is_empty(x):
            return x is None or (isinstance(x, str) and x.strip() == "")

        if is_empty(data.get("PAPI_hostname")):
            data["PAPI_hostname"] = data.get("hostname")
        return data


class Settings(BaseSettings):
    SESSION_COOKIE_NAME : str = "isisessid"
    PAPI_VERSION        : str = "18"
    remote_powerscale   : RemoteServerConfig
    this_app            : appConfig
    ssh_key_passphrase  : str | None = Field(default=None, env="SSH_KEY_PASSPHRASE")
    ssh_user_password   : str | None = Field(default=None, env="SSH_USER_PASSWORD")

    class Config:
        env_file = ".env"

def load_settings() -> Settings:
    logger = Logger(__name__)
    try:
        with open("config.yaml", "r") as f:
            data = yaml.safe_load(f)       
        settings = Settings(**data)
    except FileNotFoundError as e:
        print(f"{e.strerror}: {e.filename}", file=sys.stderr)
        exit(1)
    except yaml.YAMLError as e:
        print(f"Error parsing YAML: {e}", file=sys.stderr)
        exit(1)        
    except error_wrappers.ValidationError as e :
        print(f"Error loading settings: {e.errors().pop().get('loc')}: {e.errors().pop().get('msg')}", file=sys.stderr)
        exit(1)
    except Exception as e:
        print(f"Error loading settings: {e.args[0]}", file=sys.stderr)
        exit(1)
    else :
        print(f"Settings loaded: {settings}", file=sys.stderr)
        return settings

settings = load_settings()