import os

def remove_startup():
    startup_dir = os.path.join(os.getenv('APPDATA'), r'Microsoft\Windows\Start Menu\Programs\Startup')
    bat_path = os.path.join(startup_dir, 'AegisXDR_Silent.bat')
    
    if os.path.exists(bat_path):
        os.remove(bat_path)
        print("[-] Autostart removed. AegisAI will no longer start with Windows.")
    else:
        print("Autostart file not found.")

if __name__ == "__main__":
    remove_startup()