def encrypt_system_files():
    target_dir = '/system/root'
    key = generate_ransom_key()

    # TODO: Implement stealth mode

    start_encryption(target_dir, key)
