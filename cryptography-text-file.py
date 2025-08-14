import os
import time
import getpass
import hashlib
from colorama import init, Fore, Style, Back

# Inisialisasi colorama untuk warna di terminal
init(autoreset=True)

def clear_screen():
    """Membersihkan layar terminal"""
    os.system('cls' if os.name == 'nt' else 'clear')

def print_banner():
    """Menampilkan banner program"""
    banner = f"""
{Fore.CYAN}  
┏━┓┏━╸┏━╸╻ ╻┏━┓┏━╸╺┳┓   ╺┳╸┏━╸╻ ╻╺┳╸
┗━┓┣╸ ┃  ┃ ┃┣┳┛┣╸  ┃┃    ┃ ┣╸ ┏╋┛ ┃ 
┗━┛┗━╸┗━╸┗━┛╹┗╸┗━╸╺┻┛    ╹ ┗━╸╹ ╹ ╹
{Style.RESET_ALL}
    """
    print(banner)
    print(f"{Fore.CYAN}Versi 1 - Keamanan File Teks{Style.RESET_ALL}\n")

def progress_bar(iteration, total, prefix='', suffix='', length=50, fill='█', start_time=None):
    """Menampilkan progress bar gaya Linux untuk operasi yang sedang berjalan"""
    if start_time is None:
        start_time = time.time()
    
    elapsed_time = time.time() - start_time
    percent = 100 * (iteration / float(total))
    formatted_percent = "{0:.1f}".format(percent)
    filled_length = int(length * iteration // total)
    
    # Karakter animasi berputar gaya Linux
    spinner = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
    spin_char = spinner[int(time.time() * 10) % len(spinner)]
    
    # Warna gradien untuk progress bar
    if filled_length > 0:
        # Buat gradien warna dari biru ke hijau
        if filled_length <= length // 3:
            bar_color = Fore.BLUE
        elif filled_length <= 2 * length // 3:
            bar_color = Fore.CYAN
        else:
            bar_color = Fore.GREEN
    else:
        bar_color = Fore.WHITE
    
    # Buat bar dengan karakter yang berbeda untuk tampilan yang lebih baik
    if filled_length == length:
        bar = fill * filled_length
    else:
        bar = fill * filled_length
        if filled_length < length:
            bar += '▓'
            if filled_length + 1 < length:
                bar += '▒' * min(2, length - filled_length - 1)
                if filled_length + 3 < length:
                    bar += '░' * min(3, length - filled_length - 3)
                    if filled_length + 6 < length:
                        bar += ' ' * (length - filled_length - 6)
    
    # Hitung estimasi waktu tersisa
    if iteration > 0:
        rate = iteration / elapsed_time  # item per detik
        eta = (total - iteration) / rate if rate > 0 else 0
        
        # Format waktu yang lebih baik
        if eta < 60:
            eta_str = f"{eta:.1f}s"
        elif eta < 3600:
            eta_str = f"{eta//60}m {eta%60:.0f}s"
        else:
            eta_str = f"{eta//3600}h {(eta%3600)//60}m"
        
        # Tambahkan informasi kecepatan dengan unit yang tepat
        if rate < 1024:
            rate_str = f"{rate:.1f} B/s"
        elif rate < 1024*1024:
            rate_str = f"{rate/1024:.1f} KB/s"
        else:
            rate_str = f"{rate/(1024*1024):.1f} MB/s"
        
        # Format Linux-style dengan spinner
        info = f"{Fore.YELLOW}{spin_char}{Style.RESET_ALL} {formatted_percent}% | {rate_str} | ETA: {eta_str}"
    else:
        info = f"{Fore.YELLOW}⋯{Style.RESET_ALL} {formatted_percent}%"
    
    # Tampilkan progress bar dengan gaya Linux
    print(f'\r{prefix} [{bar_color}{bar}{Style.RESET_ALL}] {info} {suffix}', end='\r')
    
    # Tampilan ketika selesai
    if iteration == total: 
        # Gunakan karakter centang (✓) untuk menunjukkan penyelesaian
        print(f'\r{prefix} [{Fore.GREEN}{fill * length}{Style.RESET_ALL}] {Fore.GREEN}✓{Style.RESET_ALL} 100% Selesai dalam {elapsed_time:.1f}s{" "*20}')

def derive_key(password, salt=None):
    """Menghasilkan kunci dari password menggunakan PBKDF2"""
    if salt is None:
        salt = os.urandom(16)
    # Menggunakan PBKDF2 untuk menghasilkan kunci yang kuat dari password
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return key.hex(), salt

def xor_cipher(data, key):
    """Enkripsi/Dekripsi menggunakan operasi XOR dengan kunci"""
    key_bytes = bytes.fromhex(key) if isinstance(key, str) and all(c in '0123456789abcdefABCDEF' for c in key) else key.encode('utf-8')
    key_length = len(key_bytes)
    result = bytearray(len(data))
    
    # Menggunakan progress bar untuk file besar
    chunk_size = max(1, len(data) // 100)  # Bagi menjadi 100 bagian untuk progress bar
    start_time = time.time()  # Catat waktu mulai
    
    for i in range(0, len(data), chunk_size):
        end = min(i + chunk_size, len(data))
        chunk = data[i:end]
        for j in range(len(chunk)):
            result[i+j] = chunk[j] ^ key_bytes[(i+j) % key_length]
        progress_bar(end, len(data), prefix=f'{Fore.CYAN}Memproses:', suffix='', length=40, start_time=start_time)
        time.sleep(0.01)  # Sedikit delay untuk efek visual
    
    return bytes(result)

def validate_file_path(file_path, mode='r'):
    """Memvalidasi path file"""
    if not file_path:
        return False, f"{Fore.RED}Error: Nama file tidak boleh kosong!{Style.RESET_ALL}"
    
    # Cek apakah direktori ada untuk mode penulisan
    if mode in ['w', 'wb']:
        directory = os.path.dirname(file_path)
        if directory and not os.path.exists(directory):
            try:
                os.makedirs(directory)
                return True, f"{Fore.GREEN}Direktori {directory} dibuat.{Style.RESET_ALL}"
            except Exception as e:
                return False, f"{Fore.RED}Error: Tidak dapat membuat direktori: {e}{Style.RESET_ALL}"
    
    # Cek apakah file ada untuk mode pembacaan
    if mode in ['r', 'rb'] and not os.path.exists(file_path):
        return False, f"{Fore.RED}Error: File {file_path} tidak ditemukan!{Style.RESET_ALL}"
    
    return True, ""

def encrypt_file(input_file, output_file, password):
    """Menyamarkan teks dalam file dan menyimpan hasilnya"""
    # Validasi file input
    valid, message = validate_file_path(input_file, 'rb')
    if not valid:
        print(message)
        return
    
    # Validasi file output
    valid, message = validate_file_path(output_file, 'w')
    if not valid and message:
        print(message)
        if not valid:
            return
    
    try:
        with open(input_file, 'rb') as f:
            plaintext = f.read()
    except Exception as e:
        print(f"{Fore.RED}Error saat membaca file: {e}{Style.RESET_ALL}")
        return
    
    # Menghasilkan salt dan kunci dari password
    salt = os.urandom(16)
    key, _ = derive_key(password, salt)
    
    print(f"\n{Fore.CYAN}Mengenkripsi file...{Style.RESET_ALL}")
    encrypted_data = xor_cipher(plaintext, key)
    hex_encrypted = encrypted_data.hex()  # Konversi ke heksadesimal
    
    # Menyimpan salt di awal file untuk dekripsi nanti
    salt_hex = salt.hex()
    
    try:
        with open(output_file, 'w') as f:
            f.write(salt_hex + '\n' + hex_encrypted)
        print(f"\n{Fore.GREEN}✓ File berhasil disamarkan!{Style.RESET_ALL}")
        print(f"  Disimpan sebagai {Fore.YELLOW}{output_file}{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}Error saat menyimpan file: {e}{Style.RESET_ALL}")

def decrypt_file(input_file, output_file, password):
    """Membaca file tersamarkan dan mengembalikan teks asli"""
    # Validasi file input
    valid, message = validate_file_path(input_file, 'r')
    if not valid:
        print(message)
        return
    
    # Validasi file output
    valid, message = validate_file_path(output_file, 'w')
    if not valid and message:
        print(message)
        if not valid:
            return
    
    try:
        with open(input_file, 'r') as f:
            lines = f.read().strip().split('\n', 1)
            if len(lines) < 2:
                print(f"{Fore.RED}Format file tidak valid! File harus berisi salt dan data terenkripsi.{Style.RESET_ALL}")
                return
            salt_hex, hex_data = lines
    except Exception as e:
        print(f"{Fore.RED}Error saat membaca file: {e}{Style.RESET_ALL}")
        return

    try:
        salt = bytes.fromhex(salt_hex)
        encrypted_data = bytes.fromhex(hex_data)
    except ValueError:
        print(f"{Fore.RED}Format file tidak valid! Pastikan file berisi teks heksadesimal.{Style.RESET_ALL}")
        return
    
    # Menghasilkan kunci dari password dan salt yang disimpan
    key, _ = derive_key(password, salt)
    
    print(f"\n{Fore.CYAN}Mendekripsi file...{Style.RESET_ALL}")
    decrypted_data = xor_cipher(encrypted_data, key)

    try:
        # Coba decode sebagai UTF-8, jika gagal mungkin kunci salah atau file biner
        try:
            plaintext = decrypted_data.decode('utf-8')
            is_text = True
        except UnicodeDecodeError:
            # Mungkin file biner atau kunci salah
            is_text = False
            plaintext = decrypted_data
        
        # Tulis hasil dekripsi
        mode = 'w' if is_text else 'wb'
        with open(output_file, mode) as f:
            if is_text:
                f.write(plaintext)
            else:
                f.write(plaintext)
        
        print(f"\n{Fore.GREEN}✓ File berhasil didekripsi!{Style.RESET_ALL}")
        print(f"  Disimpan sebagai {Fore.YELLOW}{output_file}{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}Error: {e}{Style.RESET_ALL}")
        print(f"{Fore.RED}Kunci mungkin salah atau file korup!{Style.RESET_ALL}")

def preview_encrypted(input_file):
    """Melihat isi file tersamarkan"""
    valid, message = validate_file_path(input_file, 'r')
    if not valid:
        print(message)
        return
    
    try:
        with open(input_file, 'r') as f:
            lines = f.read().strip().split('\n', 1)
            if len(lines) < 2:
                print(f"{Fore.RED}Format file tidak valid! File harus berisi salt dan data terenkripsi.{Style.RESET_ALL}")
                return
            salt_hex, hex_data = lines
        
        print(f"\n{Fore.CYAN}Informasi File:{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}Nama File:{Style.RESET_ALL} {input_file}")
        print(f"  {Fore.YELLOW}Ukuran:{Style.RESET_ALL} {os.path.getsize(input_file)} bytes")
        print(f"  {Fore.YELLOW}Salt:{Style.RESET_ALL} {salt_hex[:8]}...")
        
        print(f"\n{Fore.CYAN}Isi file tersamarkan (200 karakter pertama):{Style.RESET_ALL}")
        preview = hex_data[:200] + "..." if len(hex_data) > 200 else hex_data
        print(f"{Fore.YELLOW}{preview}{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}Error saat membaca file: {e}{Style.RESET_ALL}")

def view_decrypted_content(input_file, password):
    """Melihat isi file terenkripsi tanpa membuat file baru"""
    valid, message = validate_file_path(input_file, 'r')
    if not valid:
        print(message)
        return
    
    try:
        with open(input_file, 'r') as f:
            lines = f.read().strip().split('\n', 1)
            if len(lines) < 2:
                print(f"{Fore.RED}Format file tidak valid! File harus berisi salt dan data terenkripsi.{Style.RESET_ALL}")
                return
            salt_hex, hex_data = lines
    except Exception as e:
        print(f"{Fore.RED}Error saat membaca file: {e}{Style.RESET_ALL}")
        return

    try:
        salt = bytes.fromhex(salt_hex)
        encrypted_data = bytes.fromhex(hex_data)
    except ValueError:
        print(f"{Fore.RED}Format file tidak valid! Pastikan file berisi teks heksadesimal.{Style.RESET_ALL}")
        return
    
    # Menghasilkan kunci dari password dan salt yang disimpan
    key, _ = derive_key(password, salt)
    
    print(f"\n{Fore.CYAN}Mendekripsi file...{Style.RESET_ALL}")
    decrypted_data = xor_cipher(encrypted_data, key)

    try:
        # Coba decode sebagai UTF-8, jika gagal mungkin kunci salah atau file biner
        try:
            plaintext = decrypted_data.decode('utf-8')
            is_text = True
        except UnicodeDecodeError:
            # Mungkin file biner atau kunci salah
            is_text = False
            plaintext = decrypted_data
        
        if is_text:
            print(f"\n{Fore.CYAN}Isi File Terdekripsi:{Style.RESET_ALL}")
            print(f"{Fore.GREEN}{'=' * 50}{Style.RESET_ALL}")
            print(f"{Fore.WHITE}{plaintext}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}{'=' * 50}{Style.RESET_ALL}")
        else:
            print(f"\n{Fore.YELLOW}File berisi data biner dan tidak dapat ditampilkan di terminal.{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}Ukuran data: {len(plaintext)} bytes{Style.RESET_ALL}")
            # Tampilkan representasi heksadesimal dari 100 byte pertama
            hex_preview = ' '.join(f'{b:02x}' for b in plaintext[:100])
            print(f"\n{Fore.CYAN}Preview (100 byte pertama):{Style.RESET_ALL}")
            print(f"{Fore.WHITE}{hex_preview}...{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}Error: {e}{Style.RESET_ALL}")
        print(f"{Fore.RED}Kunci mungkin salah atau file korup!{Style.RESET_ALL}")

def file_info(file_path):
    """Menampilkan informasi tentang file"""
    valid, message = validate_file_path(file_path, 'r')
    if not valid:
        print(message)
        return
    
    try:
        size = os.path.getsize(file_path)
        modified = time.ctime(os.path.getmtime(file_path))
        
        print(f"\n{Fore.CYAN}Informasi File:{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}Nama File:{Style.RESET_ALL} {file_path}")
        print(f"  {Fore.YELLOW}Ukuran:{Style.RESET_ALL} {size} bytes")
        print(f"  {Fore.YELLOW}Terakhir Diubah:{Style.RESET_ALL} {modified}")
        
        # Coba deteksi apakah file terenkripsi
        try:
            with open(file_path, 'r') as f:
                first_line = f.readline().strip()
                if len(first_line) == 32 and all(c in '0123456789abcdefABCDEF' for c in first_line):
                    print(f"  {Fore.YELLOW}Status:{Style.RESET_ALL} {Fore.GREEN}Kemungkinan file terenkripsi{Style.RESET_ALL}")
                else:
                    print(f"  {Fore.YELLOW}Status:{Style.RESET_ALL} {Fore.BLUE}Kemungkinan file teks biasa{Style.RESET_ALL}")
        except UnicodeDecodeError:
            print(f"  {Fore.YELLOW}Status:{Style.RESET_ALL} {Fore.MAGENTA}File biner{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}Error: {e}{Style.RESET_ALL}")

def list_files(directory="."):
    """Menampilkan daftar file di direktori"""
    try:
        files = os.listdir(directory)
        if not files:
            print(f"\n{Fore.YELLOW}Direktori kosong.{Style.RESET_ALL}")
            return
        
        print(f"\n{Fore.CYAN}Daftar File di {directory}:{Style.RESET_ALL}")
        for i, file in enumerate(files, 1):
            path = os.path.join(directory, file)
            if os.path.isdir(path):
                print(f"  {i}. {Fore.BLUE}[DIR] {file}/{Style.RESET_ALL}")
            else:
                size = os.path.getsize(path)
                print(f"  {i}. {Fore.GREEN}{file}{Style.RESET_ALL} ({size} bytes)")
    except Exception as e:
        print(f"{Fore.RED}Error: {e}{Style.RESET_ALL}")

def get_password(confirm=False):
    """Mendapatkan password dari pengguna dengan aman"""
    while True:
        password = getpass.getpass(f"{Fore.YELLOW}Masukkan kunci rahasia: {Style.RESET_ALL}")
        if not password:
            print(f"{Fore.RED}Kunci tidak boleh kosong!{Style.RESET_ALL}")
            continue
            
        if confirm:
            confirm_password = getpass.getpass(f"{Fore.YELLOW}Konfirmasi kunci rahasia: {Style.RESET_ALL}")
            if password != confirm_password:
                print(f"{Fore.RED}Kunci tidak cocok! Coba lagi.{Style.RESET_ALL}")
                continue
        
        return password

def encrypt_text_directly(output_file, password):
    """Mengenkripsi teks yang dimasukkan langsung dari terminal"""
    print(f"\n{Fore.CYAN}Masukkan teks yang ingin dienkripsi:{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}(Tekan Enter dua kali untuk mengakhiri input){Style.RESET_ALL}\n")
    
    # Mengumpulkan input multi-baris
    lines = []
    while True:
        line = input()
        if line.strip() == "" and (not lines or lines[-1].strip() == ""):
            # Keluar jika pengguna menekan Enter dua kali berturut-turut
            break
        lines.append(line)
    
    # Gabungkan baris-baris dengan newline
    plaintext = "\n".join(lines).encode('utf-8')
    
    if not plaintext:
        print(f"\n{Fore.RED}Error: Teks tidak boleh kosong!{Style.RESET_ALL}")
        return
    
    # Validasi file output
    valid, message = validate_file_path(output_file, 'w')
    if not valid and message:
        print(message)
        if not valid:
            return
    
    # Menghasilkan salt dan kunci dari password
    salt = os.urandom(16)
    key, _ = derive_key(password, salt)
    
    print(f"\n{Fore.CYAN}Mengenkripsi teks...{Style.RESET_ALL}")
    encrypted_data = xor_cipher(plaintext, key)
    hex_encrypted = encrypted_data.hex()  # Konversi ke heksadesimal
    
    # Menyimpan salt di awal file untuk dekripsi nanti
    salt_hex = salt.hex()
    
    try:
        with open(output_file, 'w') as f:
            f.write(salt_hex + '\n' + hex_encrypted)
        print(f"\n{Fore.GREEN}✓ Teks berhasil dienkripsi!{Style.RESET_ALL}")
        print(f"  Disimpan sebagai {Fore.YELLOW}{output_file}{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}Error saat menyimpan file: {e}{Style.RESET_ALL}")

def main():
    while True:
        clear_screen()
        print_banner()
        
        print(f"{Fore.CYAN}[#] Menu : {Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[1]{Style.RESET_ALL} {Fore.YELLOW}Samarkan File Teks{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[2]{Style.RESET_ALL} {Fore.YELLOW}Lihat File Tersamarkan{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[3]{Style.RESET_ALL} {Fore.YELLOW}Dekripsi File{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[4]{Style.RESET_ALL} {Fore.YELLOW}Lihat Isi Teks Langsung{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[5]{Style.RESET_ALL} {Fore.YELLOW}Enkripsi Teks Langsung{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[6]{Style.RESET_ALL} {Fore.YELLOW}Informasi File{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[7]{Style.RESET_ALL} {Fore.YELLOW}Lihat Daftar File{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[+]{Style.RESET_ALL} {Fore.WHITE}[8]{Style.RESET_ALL} {Fore.RED}Keluar{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*]═══════════════════════════════════[*]{Style.RESET_ALL}")

        choice = input(f"\n{Fore.CYAN}Pilih menu [1-8]: {Style.RESET_ALL}")

        if choice == '1':
            print(f"\n{Fore.CYAN}=== Samarkan File Teks ==={Style.RESET_ALL}")
            input_file = input(f"{Fore.YELLOW}Masukkan nama file sumber: {Style.RESET_ALL}")
            output_file = input(f"{Fore.YELLOW}Masukkan nama file output: {Style.RESET_ALL}")
            password = get_password(confirm=True)
            encrypt_file(input_file, output_file, password)

        elif choice == '2':
            print(f"\n{Fore.CYAN}=== Lihat File Tersamarkan ==={Style.RESET_ALL}")
            input_file = input(f"{Fore.YELLOW}Masukkan nama file tersamarkan: {Style.RESET_ALL}")
            preview_encrypted(input_file)

        elif choice == '3':
            print(f"\n{Fore.CYAN}=== Dekripsi File ==={Style.RESET_ALL}")
            input_file = input(f"{Fore.YELLOW}Masukkan nama file tersamarkan: {Style.RESET_ALL}")
            output_file = input(f"{Fore.YELLOW}Masukkan nama file output: {Style.RESET_ALL}")
            password = get_password()
            decrypt_file(input_file, output_file, password)
            
        elif choice == '4':
            print(f"\n{Fore.CYAN}=== Lihat Isi Teks Langsung ==={Style.RESET_ALL}")
            input_file = input(f"{Fore.YELLOW}Masukkan nama file tersamarkan: {Style.RESET_ALL}")
            password = get_password()
            view_decrypted_content(input_file, password)
            
        elif choice == '5':
            print(f"\n{Fore.CYAN}=== Enkripsi Teks Langsung ==={Style.RESET_ALL}")
            output_file = input(f"{Fore.YELLOW}Masukkan nama file output: {Style.RESET_ALL}")
            password = get_password(confirm=True)
            encrypt_text_directly(output_file, password)

        elif choice == '6':
            print(f"\n{Fore.CYAN}=== Informasi File ==={Style.RESET_ALL}")
            file_path = input(f"{Fore.YELLOW}Masukkan nama file: {Style.RESET_ALL}")
            file_info(file_path)

        elif choice == '7':
            print(f"\n{Fore.CYAN}=== Lihat Daftar File ==={Style.RESET_ALL}")
            directory = input(f"{Fore.YELLOW}Masukkan direktori (kosongkan untuk direktori saat ini): {Style.RESET_ALL}") or "."
            list_files(directory)

        elif choice == '8':
            print(f"\n{Fore.GREEN}Terima kasih telah menggunakan program ini!{Style.RESET_ALL}")
            break

        else:
            print(f"\n{Fore.RED}Pilihan tidak valid!{Style.RESET_ALL}")
        
        input(f"\n{Fore.CYAN}Tekan Enter untuk melanjutkan...{Style.RESET_ALL}")

if __name__ == "__main__":
    main()