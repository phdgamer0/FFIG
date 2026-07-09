#include <iostream>
#include <vector>
#include <string>
#include <chrono>

struct JobItem {
   std::string raw_word;
   std::string mutated_word;
   std::string keyword;
};
using RequestPayload = std::vector<JobItem>;

int main() {
    std::vector<RequestPayload> template_queue;
    for (int i=0; i<100000; ++i) {
        template_queue.push_back({{"word", "word", "FUZZ"}});
    }
    std::vector<std::string> next_dirs = {"1337", "404", "10", "1337/9999", "1337/8888", "404/505", "10/20", "1337/9999/1", "10/20/30"};
    std::vector<RequestPayload> master_queue;
    
    auto t1 = std::chrono::high_resolution_clock::now();
    for (std::string base_dir : next_dirs) {
        if (!base_dir.empty() && base_dir[0] == '/') base_dir = base_dir.substr(1);
        if (!base_dir.empty() && base_dir.back() != '/') base_dir += "/";
        
        for (const auto& tmpl : template_queue) {
           RequestPayload new_job = tmpl;
           for (auto& job : new_job) {
              job.mutated_word = base_dir + job.mutated_word;
           }
           master_queue.push_back(new_job);
        }
    }
    auto t2 = std::chrono::high_resolution_clock::now();
    std::cout << "Time: " << std::chrono::duration_cast<std::chrono::milliseconds>(t2-t1).count() << "ms\n";
}
