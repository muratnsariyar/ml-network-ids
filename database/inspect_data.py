import glob
import pandas as pd

# data/ klasöründeki tüm .csv dosyalarını bul
csv_files = sorted(glob.glob("data/*.csv"))
print(f"Toplam CSV dosyasi: {len(csv_files)}\n")

# İlk dosyanın ham sütun adlarından ilk 5 tanesini gör (gizli boşluklara dikkat!)
first_df = pd.read_csv(csv_files[0], nrows=5)
print("Ilk 5 ham sutun adi:", list(first_df.columns[:5]))
print("Son ham sutun adi:", repr(first_df.columns[-1]), "\n")

# Tüm 8 dosyadaki tüm saldırı etiketlerini (Label) say
all_labels = pd.Series(dtype=int)
for path in csv_files:
    df = pd.read_csv(path, usecols=lambda c: c.strip() == "Label")
    counts = df.iloc[:, 0].value_counts()
    all_labels = all_labels.add(counts, fill_value=0)

print("=== TUM 8 DOSYADAKI ETIKET DAGILIMI ===")
print(all_labels.astype(int).sort_values(ascending=False))
