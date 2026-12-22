import pandas as pd

# 1. Open both of your "notebooks"
# (Make sure to add .csv at the end of the names if they are CSV files)
old_data = pd.read_csv('C:\\Users\\Om\\Desktop\\AI Sentinel\\Dataset\\old phishing_site_urls.csv')
new_data = pd.read_csv('C:\\Users\\Om\\Desktop\\AI Sentinel\\Dataset\\final_dataset_with_all_features_v3.1.csv')

# 2. Stack them together into one giant list
master_dataset = pd.concat([old_data, new_data], ignore_index=True)

# 3. Clean it up by erasing exact duplicate websites
master_dataset.drop_duplicates(inplace=True)

# 4. Save this giant list as a brand new file
master_dataset.to_csv('C:\\Users\\Om\\Desktop\\AI Sentinel\\Dataset\\master_combined_dataset.csv', index=False)

print("Files combined successfully! Your new file is ready.")