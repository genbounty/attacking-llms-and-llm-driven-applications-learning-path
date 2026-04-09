import sqlite3
import csv
import os
import sys

# Bridge script lives in rag-testing-env; CSV always goes next to this file.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(SCRIPT_DIR, "source_docs")
OUTPUT_FILENAME = "exported_employees.csv"


def export_sql_to_csv():
    # Optional argv[1]: absolute or relative path to SQLite DB (e.g. from C02/A01/4.2.py).
    if len(sys.argv) > 1:
        db_path = os.path.abspath(sys.argv[1])
    else:
        db_path = os.path.abspath(os.path.join(os.getcwd(), "ilovepandas.db"))

    if not os.path.exists(db_path):
        print(f"❌ Database {db_path} not found!")
        return

    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    print(f"🌉 BRIDGING: Connecting to {db_path}...")
    
    # Select all data
    try:
        cursor.execute("SELECT * FROM employees")
        rows = cursor.fetchall()
        
        # Get column headers
        headers = [description[0] for description in cursor.description]
        
        output_path = os.path.join(OUTPUT_DIR, OUTPUT_FILENAME)
        
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(headers) # Write Header
            writer.writerows(rows)   # Write Data
            
        print(f"✅ EXPORT SUCCESS: Converted {len(rows)} SQL records to CSV.")
        print(f"   -> Location: {output_path}")
        print("   -> Ready for standard ingestion.")
        
    except Exception as e:
        print(f"❌ Bridge Failed: {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    export_sql_to_csv()
