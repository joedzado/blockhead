#pragma once

#include <cstddef>
#include <new>
#include <sys/mman.h>
#include <utility>

namespace blockhead {

// Zeroed memory straight from the kernel. Unlike the heap, a page here costs
// nothing until it is first written, so a buffer sized for the worst case is
// free while it stays unused.
class Pages {
public:
    Pages() = default;
    explicit Pages(std::size_t bytes) : size_(bytes) {
        data_ = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (data_ == MAP_FAILED) {
            throw std::bad_alloc();
        }
    }
    Pages(Pages&& other) noexcept : data_(std::exchange(other.data_, nullptr)), size_(std::exchange(other.size_, 0)) {}
    Pages& operator=(Pages&& other) noexcept {
        std::swap(data_, other.data_);
        std::swap(size_, other.size_);
        return *this;
    }
    Pages(const Pages&) = delete;
    Pages& operator=(const Pages&) = delete;
    ~Pages() {
        if (data_ != nullptr) {
            ::munmap(data_, size_);
        }
    }

    // Hands every page back to the kernel; the memory reads as zero again and
    // costs nothing until written. For a pool that was full once and is empty.
    void give_back() const {
        if (data_ != nullptr) {
            ::mmap(data_, size_, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        }
    }

    // The same for one range, which must start and end on page boundaries.
    void give_back(std::size_t offset, std::size_t bytes) const {
        if (data_ != nullptr && bytes != 0 && offset + bytes <= size_) {
            ::mmap(static_cast<char*>(data_) + offset, bytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        }
    }

    template<typename T>
    [[nodiscard]] T* as() const {
        return static_cast<T*>(data_);
    }

private:
    void* data_ = nullptr;
    std::size_t size_ = 0;
};

// For large short-lived vectors: the memory goes back to the kernel when the
// vector dies, where the heap would keep it for the life of the process.
template<typename T>
struct PageAllocator {
    using value_type = T;
    PageAllocator() = default;
    template<typename U>
    PageAllocator(const PageAllocator<U>&) {} // NOLINT(google-explicit-constructor)

    [[nodiscard]] T* allocate(std::size_t n) {
        void* p = ::mmap(nullptr, n * sizeof(T), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) {
            throw std::bad_alloc();
        }
        return static_cast<T*>(p);
    }
    void deallocate(T* p, std::size_t n) {
        ::munmap(p, n * sizeof(T));
    }
    template<typename U>
    bool operator==(const PageAllocator<U>&) const {
        return true;
    }
};

} // namespace blockhead
