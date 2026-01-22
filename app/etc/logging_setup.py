import logging
from logging.handlers import RotatingFileHandler

def setup_logging(log_cfg):
    root = logging.getLogger()
    root.setLevel(log_cfg.level)

    root.handlers.clear()

    formatter = logging.Formatter(log_cfg.format)

    if log_cfg.console.enabled:
        ch = logging.StreamHandler()
        ch.setFormatter(formatter)
        root.addHandler(ch)

    if log_cfg.file and log_cfg.file.enabled:
        fh = RotatingFileHandler(
            filename=log_cfg.file.path,
            maxBytes=log_cfg.file.max_bytes,
            backupCount=log_cfg.file.backup_count,
        )
        fh.setFormatter(formatter)
        root.addHandler(fh)

    # Optional: noisy libs drosseln
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    logging.getLogger("http.client").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)