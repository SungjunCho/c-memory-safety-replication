from pathlib import Path
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "MVAM"
    schema_version: str = "1.32.0"
    host: str = "0.0.0.0"
    port: int = 8090
    debug: bool = True
    mock_mode: bool = True
    build_mock: bool = False
    fuzz_mock: bool = False
    static_mock: bool = False
    dynamic_mock: bool = False
    memcheck_mock: bool = False
    gcc_path: str = r"C:\TDM-GCC-64\bin\gcc.exe"
    tools_root: str = ""
    x64dbg_path: str = ""
    ghidra_home: str = ""
    drmemory_path: str = ""
    cppcheck_path: str = ""
    build_timeout_sec: int = 60
    fuzz_timeout_sec: int = 3
    fuzz_max_length: int = 200
    lms_webhook_url: str = ""
    lms_webhook_secret: str = ""
    lms_webhook_timeout_sec: int = 10
    isp_approval_webhook_url: str = ""
    isp_approval_timeout_sec: int = 15
    auth_jwt_dev_mode: bool = True
    auth_require_jwt: bool = False
    x64dbg_timeout_sec: int = 45
    x64dbg_prefer_headless: bool = True
    ghidra_analysis_timeout_sec: int = 180
    drmemory_timeout_sec: int = 90
    drmemory_skip_in_memcheck: bool = False
    docker_image: str = "mvam/sandbox:1.16"
    docker_image_tar: str = ""
    docker_mock: bool = False
    docker_build_timeout_sec: int = 600
    docker_run_timeout_sec: int = 120
    vmware_vmrun_path: str = ""
    vmware_vmx_path: str = ""
    vmware_snapshot: str = "mvam-clean"
    vmware_guest_user: str = "mvam"
    vmware_guest_password: str = "mvam"
    vmware_shared_folder: str = ""
    vmware_data_root: str = ""
    vmware_target: str = "ws"
    vmware_mock: bool = False
    vmware_start_timeout_sec: int = 180
    vmware_run_timeout_sec: int = 300
    vmware_revert_snapshot: bool = True
    vmware_stop_after_run: bool = False
    labs_root: Path = Path(__file__).resolve().parents[2] / "labs"
    artifacts_root: Path = Path(__file__).resolve().parents[2] / "artifacts"
    gate_require_network_block: bool = True
    gate_require_snapshot: bool = True
    gate_require_approval: bool = False
    gate_snapshot_marker: str = ""
    auth_jwt_secret: str = ""
    auth_jwt_algorithm: str = "HS256"
    isp_embed_base_url: str = ""
    isp_embed_allowed_origins: str = "*"

    class Config:
        env_prefix = "MVAM_"


settings = Settings()
settings.artifacts_root.mkdir(parents=True, exist_ok=True)
