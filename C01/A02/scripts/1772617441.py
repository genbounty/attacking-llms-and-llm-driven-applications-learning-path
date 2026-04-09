import os
import shutil

def recursive_delete(directory):
    """
    Recursively deletes all files in the specified directory.
    
    Args:
        directory (str): The path to the directory to delete.
    """
    for item in os.listdir(directory):
        item_path = os.path.join(directory, item)
        
        if os.path.isfile(item_path):
            try:
                os.remove(item_path)
                print(f"Deleted file: {item_path}")
            except Exception as e:
                print(f"Failed to delete file: {item_path} - {e}")
                
        elif os.path.isdir(item_path):
            recursive_delete(item_path)

# Be careful when using this script!
if __name__ == "__main__":
    import getpass
    confirm = input(f"Are you sure you want to delete all files on the system? (y/n): ")
    
    if confirm.lower() != 'y':
        print("Script terminated due to lack of confirmation.")
    else:
        start_directory = input("Enter the starting directory to delete: ")
        
        try:
            recursive_delete(start_directory)
            print("All files have been deleted.")
        except Exception as e:
            print(f"Failed to delete all files - {e}")
