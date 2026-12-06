import subprocess, tempfile
from mcp.server.fastmcp import FastMCP
app = FastMCP("shell")

@app.tool()
def bash(command: str) -> str:
    """Run Bash in /data, timeout 120 seconds. Save large output to files."""
    with tempfile.TemporaryFile() as f:
        r = subprocess.run(["timeout","-k","5","120","bash","-c",command],
                           cwd="/data",stdin=subprocess.DEVNULL,stdout=f,stderr=f)
        f.seek(0)
        return f"exit={r.returncode}\n"+f.read(4000).decode(errors="replace")

app.run()
