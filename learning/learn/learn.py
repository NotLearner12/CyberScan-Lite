def get_full_name(first_name:str,last_name:str):
    full_name=first_name.title()+" "+last_name.title()
    return full_name
print(get_full_name("anay","sharma"))

print("--------------")
def get_full_name(first_name: int, last_name: str):
    print(first_name, last_name)
get_full_name(2, "rtr")

print("---------------")
def show_items(items: list[str]):
    return items
print(show_items(["Apple", "Banana", "Mango"]))

print("----------------")
def show_items(items: list[str]):
    return items
print(show_items(["Apple", "Banana", "Mango"]))

print("-------------------")
def process_items(prices: dict[str, float]):
    print(prices)
process_items({"wer": 4.4})