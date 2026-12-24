def pytest_configure(config):
    config.addinivalue_line(
        "markers", "lab: precisa do laboratório em lab/docker-compose.yml no ar"
    )
